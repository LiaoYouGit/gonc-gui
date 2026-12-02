//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ipHelper           = windows.NewLazySystemDLL("iphlpapi.dll")
	convertAliasToLUID = ipHelper.NewProc("ConvertInterfaceAliasToLuid")
	initializeAddress  = ipHelper.NewProc("InitializeUnicastIpAddressEntry")
	createAddress      = ipHelper.NewProc("CreateUnicastIpAddressEntry")
	deleteAddress      = ipHelper.NewProc("DeleteUnicastIpAddressEntry")
	setIPInterface     = ipHelper.NewProc("SetIpInterfaceEntry")
	initializeRoute    = ipHelper.NewProc("InitializeIpForwardEntry")
	createRoute        = ipHelper.NewProc("CreateIpForwardEntry2")
	deleteRoute        = ipHelper.NewProc("DeleteIpForwardEntry2")
)

// Mutating IP Helper calls are kept behind this small boundary so failure and
// rollback tests never change the host's real network configuration.
type windowsNetworkAPI struct {
	lookupLUID    func(string) (uint64, error)
	addresses     func() ([]windows.MibUnicastIpAddressRow, error)
	createAddress func(*windows.MibUnicastIpAddressRow) error
	deleteAddress func(*windows.MibUnicastIpAddressRow) error
	getInterface  func(*windows.MibIpInterfaceRow) error
	setInterface  func(*windows.MibIpInterfaceRow) error
	createRoute   func(*windows.MibIpForwardRow2) error
	deleteRoute   func(*windows.MibIpForwardRow2) error
}

var nativeWindowsNetwork = windowsNetworkAPI{
	lookupLUID: windowsInterfaceLUID,
	addresses:  readWindowsAddresses,
	createAddress: func(row *windows.MibUnicastIpAddressRow) error {
		return callIPHelper(createAddress, unsafe.Pointer(row))
	},
	deleteAddress: func(row *windows.MibUnicastIpAddressRow) error {
		return callIPHelper(deleteAddress, unsafe.Pointer(row))
	},
	getInterface: windows.GetIpInterfaceEntry,
	setInterface: func(row *windows.MibIpInterfaceRow) error { return callIPHelper(setIPInterface, unsafe.Pointer(row)) },
	createRoute:  func(row *windows.MibIpForwardRow2) error { return callIPHelper(createRoute, unsafe.Pointer(row)) },
	deleteRoute:  func(row *windows.MibIpForwardRow2) error { return callIPHelper(deleteRoute, unsafe.Pointer(row)) },
}

func callIPHelper(proc *windows.LazyProc, row unsafe.Pointer) error {
	if err := proc.Find(); err != nil {
		return err
	}
	status, _, _ := proc.Call(uintptr(row))
	// NETIOAPI returns a status code, not GetLastError.
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}

func windowsInterfaceLUID(name string) (uint64, error) {
	alias, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	if err := convertAliasToLUID.Find(); err != nil {
		return 0, err
	}
	var luid uint64
	status, _, _ := convertAliasToLUID.Call(uintptr(unsafe.Pointer(alias)), uintptr(unsafe.Pointer(&luid)))
	if status != 0 {
		return 0, syscall.Errno(status)
	}
	return luid, nil
}

func readWindowsAddresses() ([]windows.MibUnicastIpAddressRow, error) {
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_INET, &table); err != nil {
		return nil, err
	}
	if table == nil {
		return nil, fmt.Errorf("GetUnicastIpAddressTable returned a nil table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return append([]windows.MibUnicastIpAddressRow(nil), unsafe.Slice(&table.Table[0], table.NumEntries)...), nil
}

func (s *Session) network() *windowsNetworkAPI {
	if s.networkAPI != nil {
		return s.networkAPI
	}
	return &nativeWindowsNetwork
}

func (s *Session) vpnLUID() (uint64, error) {
	if s.interfaceLUID != 0 {
		return s.interfaceLUID, nil
	}
	luid, err := s.network().lookupLUID(interfaceName)
	if err != nil {
		return 0, fmt.Errorf("find VPN interface %s: %w", interfaceName, err)
	}
	if luid == 0 {
		return 0, fmt.Errorf("invalid VPN interface %s", interfaceName)
	}
	s.interfaceLUID = luid
	return luid, nil
}

func windowsSockaddr(addr netip.Addr) windows.RawSockaddrInet {
	var raw windows.RawSockaddrInet
	if addr.Is4() {
		sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw))
		sa.Family, sa.Addr = windows.AF_INET, addr.As4()
	} else {
		sa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
		sa.Family, sa.Addr = windows.AF_INET6, addr.As16()
	}
	return raw
}

func newWindowsAddress(luid uint64, cidr string) (windows.MibUnicastIpAddressRow, error) {
	var row windows.MibUnicastIpAddressRow
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return row, err
	}
	if err := initializeAddress.Find(); err != nil {
		return row, err
	}
	initializeAddress.Call(uintptr(unsafe.Pointer(&row))) // void, no status code
	raw := windowsSockaddr(prefix.Addr())                 // Keep host bits for interface addresses.
	row.Address = *(*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
	row.InterfaceLuid = luid
	row.PrefixOrigin, row.SuffixOrigin = 1, 1 // IpPrefixOriginManual / IpSuffixOriginManual
	row.ValidLifetime, row.PreferredLifetime = ^uint32(0), ^uint32(0)
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.SkipAsSource = 0
	row.DadState = 4 // IpDadStatePreferred (optimistic DAD, as used by Wintun clients)
	return row, nil
}

func (s *Session) configureIPv4Address() error {
	luid, err := s.vpnLUID()
	if err != nil {
		return err
	}
	row, err := newWindowsAddress(luid, interfaceIPv4+"/24")
	if err != nil {
		return err
	}
	rows, err := s.network().addresses()
	if err != nil {
		return fmt.Errorf("read VPN IPv4 addresses: %w", err)
	}
	// Like netsh set address static, replace existing IPv4 addresses on this
	// adapter only. Wintun installs its adapter with DHCP disabled.
	for i := range rows {
		old := &rows[i]
		if old.InterfaceLuid != luid || old.Address.Family != windows.AF_INET {
			continue
		}
		if err := s.network().deleteAddress(old); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return fmt.Errorf("remove old VPN IPv4 address: %w", err)
		}
	}
	return s.network().createAddress(&row)
}

func (s *Session) configureIPv6Address() error {
	luid, err := s.vpnLUID()
	if err != nil {
		return err
	}
	for _, cidr := range []string{"fd00::2/128", "fd60:173:33::2/128"} {
		row, err := newWindowsAddress(luid, cidr)
		if err != nil {
			return err
		}
		// Preserve the previous best-effort cleanup of the two legacy addresses.
		_ = s.network().deleteAddress(&row)
	}
	row, err := newWindowsAddress(luid, "fd60:173:33::2/128")
	if err != nil {
		return err
	}
	if err := s.network().createAddress(&row); err != nil {
		return fmt.Errorf("configure VPN IPv6 address: %w", err)
	}
	return nil
}

func (s *Session) configureInterfaceMetric() error {
	luid, err := s.vpnLUID()
	if err != nil {
		return err
	}
	families := []uint16{windows.AF_INET}
	if s.config.EnableIPv6 {
		families = append(families, windows.AF_INET6)
	}
	for _, family := range families {
		row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: luid}
		if err := s.network().getInterface(&row); err != nil {
			return fmt.Errorf("read VPN interface metric (family %d): %w", family, err)
		}
		// Read-modify-write: do not reset MTU, forwarding, DAD or other settings.
		row.UseAutomaticMetric = 0
		row.Metric = uint32(normalizeRouteMetric(s.config.RouteMetric))
		// Required by SetIpInterfaceEntry, even when Get returned another value.
		if family == windows.AF_INET {
			row.SitePrefixLength = 0
		}
		if err := s.network().setInterface(&row); err != nil {
			return fmt.Errorf("configure VPN interface metric (family %d): %w", family, err)
		}
	}
	return nil
}

func newWindowsRoute(luid uint64, cidr string, metric int) (windows.MibIpForwardRow2, error) {
	var row windows.MibIpForwardRow2
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return row, err
	}
	prefix = prefix.Masked()
	if err := initializeRoute.Find(); err != nil {
		return row, err
	}
	initializeRoute.Call(uintptr(unsafe.Pointer(&row))) // void
	row.InterfaceLuid = luid
	row.DestinationPrefix = windows.IpAddressPrefix{Prefix: windowsSockaddr(prefix.Addr()), PrefixLength: uint8(prefix.Bits())}
	nextHop := netip.IPv4Unspecified()
	if prefix.Addr().Is6() {
		nextHop = netip.IPv6Unspecified()
	}
	row.NextHop = windowsSockaddr(nextHop)
	row.SitePrefixLength = 0
	row.Metric = uint32(normalizeRouteMetric(metric))
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	row.Publish = 0
	row.ValidLifetime, row.PreferredLifetime = ^uint32(0), ^uint32(0)
	return row, nil
}

func (s *Session) addWindowsRoutes() error {
	luid, err := s.vpnLUID()
	if err != nil {
		return err
	}
	for _, cidr := range s.config.Routes {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		row, err := newWindowsRoute(luid, cidr, s.config.RouteMetric)
		if err != nil {
			return fmt.Errorf("invalid VPN route %s: %w", cidr, err)
		}
		if err := s.network().createRoute(&row); err != nil {
			return fmt.Errorf("add VPN route %s: %w", cidr, err)
		}
		// Record exact interface identity and next hop only after successful add.
		s.ownedRoutes = append(s.ownedRoutes, row)
	}
	return nil
}

func (s *Session) cleanupRoutes() {
	for i := range s.ownedRoutes {
		_ = s.network().deleteRoute(&s.ownedRoutes[i])
	}
	s.ownedRoutes = nil
}

// bypassRoutePlan is one host route that steers a peer address out of the VPN
// capture routes and back onto the physical uplink.
type bypassRoutePlan struct {
	row windows.MibIpForwardRow2
	ip  netip.Addr
}

// localInterfaceAddresses lists every address currently assigned to the host
// on any interface. Peer IPs reported by the engine include the host's own
// address when a punch attempt looped back (self-connect), and routing our own
// address via an external gateway would break local connectivity.
func localInterfaceAddresses() (map[netip.Addr]struct{}, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	own := make(map[netip.Addr]struct{})
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok || !ip.IsValid() {
				continue
			}
			own[ip.Unmap()] = struct{}{}
		}
	}
	return own, nil
}

// planWindowsBypassRoutes is the pure core of configureBypassRoutes. For each
// peer IP it selects the physical default route of the same family and plans a
// host route (/32 or /128) cloned from that default's interface and next hop.
// Host routes survive TCP path-cache flushes: longest-prefix matching keeps
// sending peer traffic to the physical uplink no matter how often the VPN
// capture routes are re-added during reconnect cycles.
func planWindowsBypassRoutes(ips []string, own map[netip.Addr]struct{}, table []windows.MibIpForwardRow2, vpnLUID uint64, metric int) ([]bypassRoutePlan, []string) {
	// One physical default per family: the non-VPN 0.0.0.0/0 (or ::/0) row with
	// the lowest metric.
	type familyDefault struct {
		luid    uint64
		ifIndex uint32
		nextHop windows.RawSockaddrInet
		metric  uint32
		found   bool
	}
	defaults := map[uint16]*familyDefault{
		windows.AF_INET:  {},
		windows.AF_INET6: {},
	}
	for i := range table {
		row := &table[i]
		prefix, ok := windowsRoutePrefix(row.DestinationPrefix)
		if !ok || prefix.Bits() != 0 || !prefix.Addr().IsUnspecified() {
			continue
		}
		family := uint16(windows.AF_INET)
		if !prefix.Addr().Is4() {
			family = windows.AF_INET6
		}
		d := defaults[family]
		if row.InterfaceLuid != 0 && row.InterfaceLuid == vpnLUID {
			continue
		}
		if d.found && row.Metric >= d.metric {
			continue
		}
		d.luid = row.InterfaceLuid
		d.ifIndex = row.InterfaceIndex
		d.nextHop = row.NextHop
		d.metric = row.Metric
		d.found = true
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	var plans []bypassRoutePlan
	var skipped []string
	addSkip := func(raw string, ip netip.Addr, why string) {
		if ip.IsValid() {
			skipped = append(skipped, fmt.Sprintf("%s (%s)", ip, why))
		} else {
			skipped = append(skipped, fmt.Sprintf("%q (%s)", raw, why))
		}
	}
	for _, raw := range ips {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			addSkip(raw, netip.Addr{}, "invalid address")
			continue
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			addSkip(raw, ip, "not a routable unicast address")
			continue
		}
		if _, mine := own[ip]; mine {
			addSkip(raw, ip, "own address (self-connect report)")
			continue
		}
		family := uint16(windows.AF_INET)
		if !ip.Is4() {
			family = windows.AF_INET6
		}
		d := defaults[family]
		if !d.found {
			addSkip(raw, ip, "no physical default route in family")
			continue
		}
		// On-link peers (same subnet as the physical interface) already escape
		// the capture routes through their connected route, which is longer
		// than the /1 capture prefixes; a gateway route would be wrong for them.
		onLink := false
		for j := range table {
			peer := &table[j]
			prefix, ok := windowsRoutePrefix(peer.DestinationPrefix)
			if !ok || prefix.Bits() == 0 || !prefix.Contains(ip) {
				continue
			}
			if peer.InterfaceLuid != 0 && peer.InterfaceLuid == d.luid {
				onLink = true
				break
			}
		}
		if onLink {
			addSkip(raw, ip, "on-link via physical interface")
			continue
		}
		bits := uint8(32)
		if family == windows.AF_INET6 {
			bits = 128
		}
		var row windows.MibIpForwardRow2
		if err := initializeRoute.Find(); err == nil {
			initializeRoute.Call(uintptr(unsafe.Pointer(&row))) // void
		}
		row.InterfaceLuid = d.luid
		row.InterfaceIndex = d.ifIndex
		row.DestinationPrefix = windows.IpAddressPrefix{
			Prefix:       windowsSockaddr(ip),
			PrefixLength: bits,
		}
		row.NextHop = d.nextHop
		row.SitePrefixLength = 0
		row.Metric = uint32(normalizeRouteMetric(metric))
		row.Protocol = windows.MIB_IPPROTO_NETMGMT
		row.Publish = 0
		row.ValidLifetime, row.PreferredLifetime = ^uint32(0), ^uint32(0)
		plans = append(plans, bypassRoutePlan{row: row, ip: ip})
	}
	return plans, skipped
}

// configureBypassRoutes installs host routes that pin the engine's peer
// addresses to the physical uplink. Without them, re-adding the capture routes
// after each tunnel reconnect flushes Windows' TCP path cache and drags the
// established punch connection into the VPN adapter, where its packets are
// silently dropped until TCP gives up (~20s) — the reconnect death loop.
func (s *Session) configureBypassRoutes(trace func(string)) error {
	if len(s.config.BypassIPs) == 0 {
		traceVPNMessage(trace, "System VPN step: configure bypass routes skipped (no peer IPs reported)")
		return nil
	}
	vpnLUID, err := s.vpnLUID()
	if err != nil {
		return err
	}
	table, err := readWindowsRouteTable()
	if err != nil {
		return fmt.Errorf("read route table for bypass: %w", err)
	}
	own, err := localInterfaceAddresses()
	if err != nil {
		return fmt.Errorf("read local addresses for bypass: %w", err)
	}
	plans, skipped := planWindowsBypassRoutes(s.config.BypassIPs, own, table, vpnLUID, s.config.RouteMetric)
	for _, note := range skipped {
		traceVPNMessage(trace, "System VPN step: bypass route for "+note+" skipped")
	}
	if len(plans) == 0 {
		traceVPNMessage(trace, "System VPN step: configure bypass routes completed with no eligible peer IPs")
		return nil
	}
	for _, plan := range plans {
		err := s.network().createRoute(&plan.row)
		if err != nil && errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			// A route with the same destination already exists (stale from a
			// previous session or added by the operator). Leave it alone and do
			// not record ownership for it.
			traceVPNMessage(trace, fmt.Sprintf("System VPN step: bypass route for %s already present", plan.ip))
			continue
		}
		if err != nil {
			return fmt.Errorf("add bypass route for %s: %w", plan.ip, err)
		}
		s.ownedRoutes = append(s.ownedRoutes, plan.row)
		traceVPNMessage(trace, fmt.Sprintf("System VPN step: bypass route for %s added via physical uplink", plan.ip))
	}
	return nil
}
