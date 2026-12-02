//go:build windows

package winvpn

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func uplinkRow(ifaceIndex uint32, dest netip.Addr, bits int, nextHop netip.Addr, metric uint32) windows.MibIpForwardRow2 {
	var row windows.MibIpForwardRow2
	row.InterfaceIndex = ifaceIndex
	row.DestinationPrefix = windows.IpAddressPrefix{Prefix: windowsSockaddr(dest), PrefixLength: uint8(bits)}
	row.NextHop = windowsSockaddr(nextHop)
	row.Metric = metric
	return row
}

func uplinkIface(index int, name string, flags net.Flags) net.Interface {
	return net.Interface{Index: index, Name: name, Flags: flags, MTU: 1500}
}

func TestUplinkInterfaceNameFromTablePicksLowestMetricPhysical(t *testing.T) {
	ifaces := []net.Interface{
		uplinkIface(12, "以太网", net.FlagUp),
		uplinkIface(44, "vEthernet (WSL)", net.FlagUp),
	}
	table := []windows.MibIpForwardRow2{
		uplinkRow(44, netip.IPv4Unspecified(), 0, netip.MustParseAddr("172.20.0.1"), 5000),
		uplinkRow(12, netip.IPv4Unspecified(), 0, netip.MustParseAddr("192.168.192.1"), 25),
		// Unrelated more-specific route must not influence the choice.
		uplinkRow(44, netip.MustParseAddr("192.168.137.0"), 24, netip.IPv4Unspecified(), 1),
	}
	if got := UplinkInterfaceNameFromTable(table, ifaces); got != "以太网" {
		t.Fatalf("UplinkInterfaceNameFromTable = %q, want 以太网 (lowest-metric physical default route)", got)
	}
}

func TestUplinkInterfaceNameFromTableExcludesVirtualAndSpecial(t *testing.T) {
	ifaces := []net.Interface{
		uplinkIface(7, "Gonc", net.FlagUp),
		uplinkIface(9, "TAP-Windows Adapter V9", net.FlagUp),
		uplinkIface(10, "utun3", net.FlagUp),
		uplinkIface(11, "Loopback Pseudo-Interface 1", net.FlagUp|net.FlagLoopback),
		uplinkIface(13, "本地连接* 10", 0), // down
		uplinkIface(12, "以太网", net.FlagUp),
	}
	table := []windows.MibIpForwardRow2{
		uplinkRow(7, netip.IPv4Unspecified(), 0, netip.IPv4Unspecified(), 1),
		uplinkRow(9, netip.IPv4Unspecified(), 0, netip.MustParseAddr("10.9.9.1"), 1),
		uplinkRow(10, netip.IPv4Unspecified(), 0, netip.MustParseAddr("10.10.0.1"), 1),
		uplinkRow(11, netip.IPv4Unspecified(), 0, netip.IPv4Unspecified(), 1),
		uplinkRow(13, netip.IPv4Unspecified(), 0, netip.MustParseAddr("192.168.137.1"), 1),
		// LUID-only row (InterfaceIndex 0) must be skipped entirely.
		{InterfaceLuid: 99, DestinationPrefix: windows.IpAddressPrefix{Prefix: windowsSockaddr(netip.IPv4Unspecified()), PrefixLength: 0}, Metric: 1},
		uplinkRow(12, netip.IPv4Unspecified(), 0, netip.MustParseAddr("192.168.192.1"), 25),
		// IPv6 default route must not satisfy the IPv4 lookup.
		uplinkRow(13, netip.IPv6Unspecified(), 0, netip.IPv6Unspecified(), 1),
	}
	if got := UplinkInterfaceNameFromTable(table, ifaces); got != "以太网" {
		t.Fatalf("UplinkInterfaceNameFromTable = %q, want 以太网", got)
	}
}

func TestUplinkInterfaceNameFromTableEmpty(t *testing.T) {
	ifaces := []net.Interface{uplinkIface(12, "以太网", net.FlagUp)}
	if got := UplinkInterfaceNameFromTable(nil, ifaces); got != "" {
		t.Fatalf("UplinkInterfaceNameFromTable(nil) = %q, want empty", got)
	}
	table := []windows.MibIpForwardRow2{
		uplinkRow(12, netip.MustParseAddr("192.168.192.0"), 24, netip.IPv4Unspecified(), 25),
	}
	if got := UplinkInterfaceNameFromTable(table, ifaces); got != "" {
		t.Fatalf("UplinkInterfaceNameFromTable(subnet-only) = %q, want empty", got)
	}
	if got := UplinkInterfaceNameFromTable(table, nil); got != "" {
		t.Fatalf("UplinkInterfaceNameFromTable(no ifaces) = %q, want empty", got)
	}
}
