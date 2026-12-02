//go:build windows

package winvpn

import (
	"net"

	"golang.org/x/sys/windows"
)

// UplinkInterfaceName resolves the physical uplink from the Windows route
// table: the IPv4 default route (0.0.0.0/0) with the lowest route metric,
// excluding the VPN adapter itself and virtual adapters (gonc/tun/tap/wg/ppp/
// ipsec). Unlike a dial probe this performs no network I/O at all, so it also
// works right after boot, under a blocking firewall, or while the physical
// stack is still settling — exactly the situations where a failed probe used
// to leave the full-tunnel client without its -local protection.
func UplinkInterfaceName() string {
	table, err := readWindowsRouteTable()
	if err != nil {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	return UplinkInterfaceNameFromTable(table, ifaces)
}

// UplinkInterfaceNameFromTable is the pure core of UplinkInterfaceName.
func UplinkInterfaceNameFromTable(table []windows.MibIpForwardRow2, ifaces []net.Interface) string {
	byIndex := make(map[int]*net.Interface, len(ifaces))
	for i := range ifaces {
		byIndex[ifaces[i].Index] = &ifaces[i]
	}
	var best *net.Interface
	var bestMetric uint32
	for i := range table {
		row := &table[i]
		if row.InterfaceIndex == 0 {
			continue
		}
		prefix, ok := windowsRoutePrefix(row.DestinationPrefix)
		// Only IPv4 0.0.0.0/0 rows identify the uplink; ::/0 rows and any
		// other prefix are irrelevant for choosing the physical adapter.
		if !ok || prefix.Bits() != 0 || !prefix.Addr().Is4() || !prefix.Addr().IsUnspecified() {
			continue
		}
		iface := byIndex[int(row.InterfaceIndex)]
		if iface == nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 ||
			iface.Name == interfaceName || !usableBypassInterface(iface.Name) {
			continue
		}
		if best == nil || row.Metric < bestMetric {
			best = iface
			bestMetric = row.Metric
		}
	}
	if best == nil {
		return ""
	}
	return best.Name
}
