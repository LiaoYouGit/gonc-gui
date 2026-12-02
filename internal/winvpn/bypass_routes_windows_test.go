//go:build windows

package winvpn

import (
	"net/netip"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// tableRow builds a route-table row like GetIpForwardTable2 returns.
func tableRow(luid uint64, ifIndex uint32, cidr string, gateway netip.Addr, metric uint32) windows.MibIpForwardRow2 {
	prefix := netip.MustParsePrefix(cidr)
	var raw windows.RawSockaddrInet
	if prefix.Addr().Is4() {
		sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw))
		sa.Family, sa.Addr = windows.AF_INET, prefix.Addr().As4()
	} else {
		sa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
		sa.Family, sa.Addr = windows.AF_INET6, prefix.Addr().As16()
	}
	row := windows.MibIpForwardRow2{
		InterfaceLuid:  luid,
		InterfaceIndex: ifIndex,
		DestinationPrefix: windows.IpAddressPrefix{
			Prefix:       raw,
			PrefixLength: uint8(prefix.Bits()),
		},
		Metric: metric,
	}
	if gateway.IsValid() && !gateway.IsUnspecified() {
		var gwRaw windows.RawSockaddrInet
		if gateway.Is4() {
			sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&gwRaw))
			sa.Family, sa.Addr = windows.AF_INET, gateway.As4()
		} else {
			sa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&gwRaw))
			sa.Family, sa.Addr = windows.AF_INET6, gateway.As16()
		}
		row.NextHop = gwRaw
	}
	return row
}

func plannedPrefix(t *testing.T, plan bypassRoutePlan) netip.Prefix {
	t.Helper()
	p, ok := windowsRoutePrefix(plan.row.DestinationPrefix)
	if !ok {
		t.Fatal("plan row has no parsable destination prefix")
	}
	return p
}

func plannedNextHop(t *testing.T, plan bypassRoutePlan) netip.Addr {
	t.Helper()
	nh, ok := windowsRoutePrefix(windows.IpAddressPrefix{
		Prefix:       plan.row.NextHop,
		PrefixLength: uint8(plannedPrefix(t, plan).Addr().BitLen()),
	})
	if !ok {
		t.Fatal("plan row has no parsable next hop")
	}
	return nh.Addr()
}

// The reconnect death loop regression: the peer's public punch address must be
// planned as a host route on the physical uplink so capture-route re-adds
// cannot drag the established tunnel connection into the VPN adapter.
func TestPlanWindowsBypassRoutes(t *testing.T) {
	const vpnLUID = uint64(555)
	const uplinkLUID = uint64(99)
	table := []windows.MibIpForwardRow2{
		tableRow(uplinkLUID, 9, "0.0.0.0/0", netip.MustParseAddr("192.168.192.1"), 25),
		tableRow(uplinkLUID, 9, "192.168.192.0/24", netip.Addr{}, 25),
		tableRow(vpnLUID, 77, "0.0.0.0/1", netip.Addr{}, 1),
		tableRow(vpnLUID, 77, "128.0.0.0/1", netip.Addr{}, 1),
	}
	own := map[netip.Addr]struct{}{
		netip.MustParseAddr("192.168.192.12"): {},
	}
	plans, skipped := planWindowsBypassRoutes(
		[]string{"113.74.115.235", "192.168.192.12", "169.254.9.9", "not-an-ip"},
		own, table, vpnLUID, 1,
	)
	if len(plans) != 1 {
		t.Fatalf("want exactly one plan, got %d (skipped=%v)", len(plans), skipped)
	}
	plan := plans[0]
	if got := plannedPrefix(t, plan); got != netip.MustParsePrefix("113.74.115.235/32") {
		t.Fatalf("want /32 host route, got %v", got)
	}
	if plan.row.InterfaceLuid != uplinkLUID || plan.row.InterfaceIndex != 9 {
		t.Fatalf("plan must ride the physical uplink, got luid=%d index=%d", plan.row.InterfaceLuid, plan.row.InterfaceIndex)
	}
	if got := plannedNextHop(t, plan); got != netip.MustParseAddr("192.168.192.1") {
		t.Fatalf("plan must use the physical gateway, got %v", got)
	}
	if plan.row.Metric != 1 || plan.row.Protocol != windows.MIB_IPPROTO_NETMGMT {
		t.Fatalf("wrong route policy: %+v", plan.row)
	}
	for _, note := range skipped {
		if !containsAny(note, "own address", "not a routable", "invalid") {
			t.Fatalf("unexpected skip note %q", note)
		}
	}
}

// A peer inside the physical subnet is on-link: its connected route already
// beats the /1 capture prefixes, and a gateway route would be wrong.
func TestPlanWindowsBypassSkipsOnLinkPeers(t *testing.T) {
	const vpnLUID = uint64(555)
	const uplinkLUID = uint64(99)
	table := []windows.MibIpForwardRow2{
		tableRow(uplinkLUID, 9, "0.0.0.0/0", netip.MustParseAddr("192.168.192.1"), 25),
		tableRow(uplinkLUID, 9, "192.168.10.0/24", netip.Addr{}, 25),
	}
	plans, skipped := planWindowsBypassRoutes(
		[]string{"192.168.10.106"},
		nil, table, vpnLUID, 1,
	)
	if len(plans) != 0 {
		t.Fatalf("on-link peer must not be planned, got %d plans", len(plans))
	}
	if len(skipped) != 1 || !containsAny(skipped[0], "on-link") {
		t.Fatalf("want on-link skip note, got %v", skipped)
	}
}

// The VPN adapter's own default (capture) route must never be used as the
// bypass exit, and the lowest-metric physical default wins.
func TestPlanWindowsBypassSelectsPhysicalDefault(t *testing.T) {
	const vpnLUID = uint64(555)
	const wifiLUID = uint64(100)
	const ethLUID = uint64(99)
	table := []windows.MibIpForwardRow2{
		tableRow(vpnLUID, 77, "0.0.0.0/0", netip.Addr{}, 1),                  // capture default: ignored
		tableRow(wifiLUID, 12, "0.0.0.0/0", netip.MustParseAddr("10.0.0.1"), 50),
		tableRow(ethLUID, 9, "0.0.0.0/0", netip.MustParseAddr("192.168.192.1"), 25),
	}
	plans, _ := planWindowsBypassRoutes([]string{"113.74.115.235"}, nil, table, vpnLUID, 1)
	if len(plans) != 1 {
		t.Fatalf("want one plan, got %d", len(plans))
	}
	if plans[0].row.InterfaceLuid != ethLUID || plannedNextHop(t, plans[0]) != netip.MustParseAddr("192.168.192.1") {
		t.Fatal("lowest-metric physical default must win")
	}
}

// IPv6 peers clone the ::/0 physical default into a /128 host route.
func TestPlanWindowsBypassIPv6(t *testing.T) {
	const vpnLUID = uint64(555)
	const uplinkLUID = uint64(99)
	table := []windows.MibIpForwardRow2{
		tableRow(uplinkLUID, 9, "0.0.0.0/0", netip.MustParseAddr("192.168.192.1"), 25),
		tableRow(uplinkLUID, 9, "::/0", netip.MustParseAddr("fe80::1"), 25),
	}
	plans, skipped := planWindowsBypassRoutes([]string{"2001:db8::5"}, nil, table, vpnLUID, 1)
	if len(skipped) != 0 {
		t.Fatalf("unexpected skips: %v", skipped)
	}
	if len(plans) != 1 {
		t.Fatalf("want one plan, got %d", len(plans))
	}
	if got := plannedPrefix(t, plans[0]); got != netip.MustParsePrefix("2001:db8::5/128") {
		t.Fatalf("want /128 host route, got %v", got)
	}
	if plannedNextHop(t, plans[0]) != netip.MustParseAddr("fe80::1") {
		t.Fatal("v6 plan must use the v6 physical gateway")
	}
}

// Without a physical default in the family the IP is skipped, not planned.
func TestPlanWindowsBypassNoDefault(t *testing.T) {
	table := []windows.MibIpForwardRow2{
		tableRow(99, 9, "192.168.192.0/24", netip.Addr{}, 25),
	}
	plans, skipped := planWindowsBypassRoutes([]string{"113.74.115.235"}, nil, table, 555, 1)
	if len(plans) != 0 || len(skipped) != 1 || !containsAny(skipped[0], "no physical default") {
		t.Fatalf("want a no-default skip, got plans=%d skipped=%v", len(plans), skipped)
	}
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
