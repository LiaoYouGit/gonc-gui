//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"gonc-gui/internal/hubdial"
	"gonc-gui/internal/tunengine"

	"golang.org/x/sys/windows"
)

// 反向访问 TUN（服务端侧）：独立于主 VPN 会话的 "GoncR" wintun 接口。进入
// 该接口的流量经引擎回环反向 hub（请求行协议）拼接进"已声明 allow_reverse"
// 的客户端网络。只装客户端网段的窄路由，不配 DNS、不改接口metric、不接管
// 默认路由——服务端本机网络行为不受影响。
const (
	reverseInterfaceName = "GoncR"
	reverseInterfaceIPv4 = "10.60.174.33"
)

// ReverseSession owns the reverse-access TUN: its interface address and the
// narrow routes pointing client networks into it. Created in the elevated
// helper process (wintun and route tables need admin rights).
type ReverseSession struct {
	mu            sync.Mutex
	hubAddr       string
	routes        []string
	ownedRoutes   []windows.MibIpForwardRow2
	interfaceLUID uint64
	networkAPI    *windowsNetworkAPI
}

// StartReverse brings up the reverse TUN and routes the listed CIDRs into it.
// Flows are dialed through the engine's loopback reverse hub at hubAddr.
func StartReverse(hubAddr string, routes []string, trace func(string)) (*ReverseSession, error) {
	hubAddr = strings.TrimSpace(hubAddr)
	if hubAddr == "" {
		return nil, fmt.Errorf("reverse hub address is required")
	}
	if err := CheckRuntime(); err != nil {
		return nil, err
	}
	normalized, err := normalizeReverseRoutes(routes)
	if err != nil {
		return nil, err
	}
	session := &ReverseSession{hubAddr: hubAddr, routes: normalized}
	if err := tunengine.Start(tunengine.Config{
		Device:      "tun://" + reverseInterfaceName,
		MTU:         defaultMTU,
		Outbound:    hubdial.Outbound{HubAddr: hubAddr},
		DeferredTCP: &tunengine.DeferredTCPConfig{},
	}); err != nil {
		return nil, err
	}
	if err := session.configure(trace); err != nil {
		_ = session.Stop()
		return nil, err
	}
	return session, nil
}

func (s *ReverseSession) configure(trace func(string)) error {
	step := time.Now()
	if err := waitInterface(reverseInterfaceName, 8*time.Second); err != nil {
		return err
	}
	luid, err := s.vpnLUID()
	if err != nil {
		return err
	}
	row, err := newWindowsAddress(luid, reverseInterfaceIPv4+"/24")
	if err != nil {
		return err
	}
	// Wintun adapters persist by name: replace any stale IPv4 address from a
	// previous run instead of failing on the create.
	rows, err := s.network().addresses()
	if err != nil {
		return fmt.Errorf("read reverse VPN IPv4 addresses: %w", err)
	}
	for i := range rows {
		old := &rows[i]
		if old.InterfaceLuid != luid || old.Address.Family != windows.AF_INET {
			continue
		}
		if err := s.network().deleteAddress(old); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return fmt.Errorf("remove old reverse VPN IPv4 address: %w", err)
		}
	}
	if err := s.network().createAddress(&row); err != nil {
		return fmt.Errorf("configure reverse VPN IPv4 address: %w", err)
	}
	traceVPNStep(trace, "configure reverse VPN address", step)
	return s.installRoutes(trace)
}

// UpdateRoutes atomically replaces the routed client networks (drop removed,
// add newly consented). Safe before configure completed: it just remembers.
func (s *ReverseSession) UpdateRoutes(routes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	normalized, err := normalizeReverseRoutes(routes)
	if err != nil {
		return err
	}
	s.routes = normalized
	if s.interfaceLUID == 0 {
		return nil
	}
	return s.installRoutes(nil)
}

// Stop removes the routes and tears down the TUN engine. Safe to repeat.
func (s *ReverseSession) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupRoutes()
	return tunengine.Stop()
}

func (s *ReverseSession) installRoutes(trace func(string)) error {
	step := time.Now()
	s.cleanupRoutes()
	luid, err := s.vpnLUID()
	if err != nil {
		return err
	}
	var firstErr error
	for _, cidr := range s.routes {
		row, err := newWindowsRoute(luid, cidr, defaultRouteMetric)
		if err != nil {
			firstErr = errors.Join(firstErr, fmt.Errorf("invalid reverse route %s: %w", cidr, err))
			continue
		}
		if err := s.network().createRoute(&row); err != nil {
			if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				continue
			}
			firstErr = errors.Join(firstErr, fmt.Errorf("add reverse route %s: %w", cidr, err))
			continue
		}
		s.ownedRoutes = append(s.ownedRoutes, row)
	}
	traceVPNStep(trace, fmt.Sprintf("add reverse VPN routes (%d networks)", len(s.ownedRoutes)), step)
	return firstErr
}

func (s *ReverseSession) cleanupRoutes() {
	for i := range s.ownedRoutes {
		_ = s.network().deleteRoute(&s.ownedRoutes[i])
	}
	s.ownedRoutes = nil
}

func (s *ReverseSession) network() *windowsNetworkAPI {
	if s.networkAPI != nil {
		return s.networkAPI
	}
	return &nativeWindowsNetwork
}

func (s *ReverseSession) vpnLUID() (uint64, error) {
	if s.interfaceLUID != 0 {
		return s.interfaceLUID, nil
	}
	luid, err := s.network().lookupLUID(reverseInterfaceName)
	if err != nil {
		return 0, fmt.Errorf("find reverse VPN interface %s: %w", reverseInterfaceName, err)
	}
	if luid == 0 {
		return 0, fmt.Errorf("invalid reverse VPN interface %s", reverseInterfaceName)
	}
	s.interfaceLUID = luid
	return luid, nil
}

// normalizeReverseRoutes accepts CIDRs and bare IPv4 addresses (the client's
// own_networks mix both) and returns masked /32-expanded entries. IPv6
// networks are rejected loudly: the reverse tunnel is IPv4-only by design.
func normalizeReverseRoutes(routes []string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{}, len(routes))
	for _, raw := range routes {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid reverse route %q: %w", raw, err)
			}
			if !prefix.Addr().Is4() {
				return nil, fmt.Errorf("reverse route %q is IPv6; the reverse tunnel is IPv4-only", raw)
			}
			key := prefix.Masked().String()
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				out = append(out, key)
			}
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid reverse route %q: %w", raw, err)
		}
		if !addr.Is4() {
			return nil, fmt.Errorf("reverse route %q is IPv6; the reverse tunnel is IPv4-only", raw)
		}
		key := netip.PrefixFrom(addr, 32).String()
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			out = append(out, key)
		}
	}
	return out, nil
}
