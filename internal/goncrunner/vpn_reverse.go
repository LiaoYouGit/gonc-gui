package goncrunner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v2/goncembed"

	"gonc-gui/internal/vpnhelper"
)

// 反向访问管理器（服务端角色）：随引擎会话生命周期运行。轮询
// LinkClientsSnapshot，把"已授权 allow_reverse 的客户端自身网段"取并集，
// 经提权 helper 安装/更新 "GoncR" 反向 TUN 路由。两道保护闸：
//   - 只装声明了 allow_reverse 的客户端网段（引擎反向 hub 会二次校验）；
//   - 会覆盖本机任一接口地址或任一在线客户端打洞端点的网段整段剔除，
//     避免反向路由吞掉引擎自己的隧道流量或服务端本机网络。
// helper（UAC 提权）只在首次出现可路由网段时才拉起，不让用户白点弹窗。

const reverseAccessPollInterval = 3 * time.Second

// reverseHelper 抽象提权 helper 客户端，便于单测注入假实现。
type reverseHelper interface {
	ReverseStart(hubAddr string, routes []string) error
	ReverseRoutes(routes []string) error
	ReverseStop() error
	Close() error
}

type reverseActions struct {
	snapshotClients func() []goncembed.LinkClientInfo
	reverseHubAddr  func() string
	ensureHelper    func() (reverseHelper, error)
	startReverse    func(h reverseHelper, hubAddr string, routes []string) error
	updateRoutes    func(h reverseHelper, routes []string) error
	stopReverse     func(h reverseHelper) error
	closeHelper     func(h reverseHelper)
	protectedIPs    func([]goncembed.LinkClientInfo) ([]netip.Addr, error)
	// pollInterval 为 0 时取 reverseAccessPollInterval；单测注入短间隔。
	pollInterval time.Duration
}

func defaultReverseActions(parent context.Context, session *goncembed.Session) reverseActions {
	return reverseActions{
		snapshotClients: goncembed.LinkClientsSnapshot,
		reverseHubAddr:  session.LinkReverseHubAddr,
		ensureHelper: func() (reverseHelper, error) {
			return vpnhelper.StartElevated(parent)
		},
		startReverse: func(h reverseHelper, hubAddr string, routes []string) error {
			return h.ReverseStart(hubAddr, routes)
		},
		updateRoutes: func(h reverseHelper, routes []string) error {
			return h.ReverseRoutes(routes)
		},
		stopReverse: func(h reverseHelper) error {
			return h.ReverseStop()
		},
		closeHelper: func(h reverseHelper) {
			_ = h.Close()
		},
		protectedIPs: reverseProtectedIPs,
	}
}

// runReverseAccessManager 以默认实现运行反向访问管理器，阻塞至会话结束。
func runReverseAccessManager(parent context.Context, session *goncembed.Session, sink Sink) {
	manageReverseAccess(parent, session.Done(), sink, defaultReverseActions(parent, session))
}

// manageReverseAccess 是反向访问管理器的核心循环（动作全部注入）。
func manageReverseAccess(parent context.Context, done <-chan struct{}, sink Sink, actions reverseActions) {
	var (
		mu            sync.Mutex
		helper        reverseHelper
		active        bool
		currentRoutes []string
	)
	ensureHelper := func() (reverseHelper, error) {
		mu.Lock()
		defer mu.Unlock()
		if helper != nil {
			return helper, nil
		}
		h, err := actions.ensureHelper()
		if err != nil {
			return nil, err
		}
		helper = h
		return h, nil
	}
	cleanup := func() {
		mu.Lock()
		defer mu.Unlock()
		if helper == nil {
			return
		}
		if active {
			if err := actions.stopReverse(helper); err != nil {
				emit(sink, "status", "warn", "Reverse access cleanup failed: "+err.Error())
			}
		}
		actions.closeHelper(helper)
		helper = nil
		active = false
		currentRoutes = nil
	}

	interval := actions.pollInterval
	if interval <= 0 {
		interval = reverseAccessPollInterval
	}
	var hubWaiting, helperNotice bool
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			cleanup()
			emit(sink, "status", "info", "Reverse access stopped: session ended")
			return
		case <-parent.Done():
			cleanup()
			return
		case <-ticker.C:
		}

		clients := actions.snapshotClients()
		protected, err := actions.protectedIPs(clients)
		if err != nil {
			protected = nil
		}
		want, skipped := planReverseRoutes(clients, protected)
		hub := actions.reverseHubAddr()
		if hub == "" {
			if !hubWaiting {
				hubWaiting = true
				emit(sink, "log", "info", "Reverse access: waiting for a client connection and the engine's reverse hub")
			}
			continue
		}
		hubWaiting = false
		if len(want) == 0 {
			continue // 尚无授权客户端；已在运行的反向隧道原地保留，避免反复启停
		}
		h, err := ensureHelper()
		if err != nil {
			if !helperNotice {
				helperNotice = true
				emit(sink, "status", "warn", "Reverse access needs administrator permission: "+err.Error())
			}
			continue
		}
		helperNotice = false
		mu.Lock()
		isActive, cur := active, currentRoutes
		mu.Unlock()
		if !isActive {
			emit(sink, "status", "info", "Starting reverse access tunnel (requires administrator authorization)")
			if err := actions.startReverse(h, hub, want); err != nil {
				emit(sink, "status", "error", "Reverse access failed to start: "+err.Error())
				continue
			}
			mu.Lock()
			active, currentRoutes = true, want
			mu.Unlock()
			emit(sink, "status", "info", fmt.Sprintf("Reverse access active: %d client network(s) routed", len(want)))
			emitReverseSkipped(sink, skipped)
			continue
		}
		if sameRoutes(cur, want) {
			continue
		}
		if err := actions.updateRoutes(h, want); err != nil {
			emit(sink, "status", "warn", "Reverse access route update failed: "+err.Error())
			continue
		}
		mu.Lock()
		currentRoutes = want
		mu.Unlock()
		emit(sink, "log", "info", fmt.Sprintf("Reverse access routes updated (%d network(s))", len(want)))
		emitReverseSkipped(sink, skipped)
	}
}

// emitReverseSkipped 把被剔除的网段逐条告知用户（仅在启动/路由变化时触发，
// 不会逐轮刷屏）。
func emitReverseSkipped(sink Sink, skipped []string) {
	for _, note := range skipped {
		emit(sink, "log", "warn", "Reverse access skipped network "+note)
	}
}

// planReverseRoutes 取授权客户端网段并集：IPv6 与非法条目剔除，会覆盖保护
// 地址（本机接口 / 打洞端点）的网段整段剔除。结果去重并排序，方便幂等比对。
func planReverseRoutes(clients []goncembed.LinkClientInfo, protected []netip.Addr) (routes []string, skipped []string) {
	seen := make(map[string]struct{})
	for _, c := range clients {
		if !c.AllowReverse {
			continue
		}
		for _, raw := range c.Networks {
			prefix, err := normalizeReverseCIDR(raw)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("%q (invalid network)", raw))
				continue
			}
			if !prefix.Addr().Is4() {
				skipped = append(skipped, prefix.String()+" (IPv6 not supported by the reverse tunnel)")
				continue
			}
			captured := ""
			for _, ip := range protected {
				if prefix.Contains(ip) {
					captured = ip.String()
					break
				}
			}
			if captured != "" {
				skipped = append(skipped, fmt.Sprintf("%s (overlaps %s on this machine or a tunnel endpoint)", prefix.String(), captured))
				continue
			}
			key := prefix.String()
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				routes = append(routes, key)
			}
		}
	}
	sort.Strings(routes)
	return routes, skipped
}

// normalizeReverseCIDR 接受 CIDR 或裸 IP（客户端 own_networks 两者混用）。
func normalizeReverseCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, errors.New("empty network")
	}
	if strings.Contains(raw, "/") {
		return netip.ParsePrefix(raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// reverseProtectedIPs 汇总本机所有接口地址与在线客户端的打洞端点地址：
// 反向路由决不能覆盖这些地址所在的网段。
func reverseProtectedIPs(clients []goncembed.LinkClientInfo) ([]netip.Addr, error) {
	var ips []netip.Addr
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		addrs, addrErr := ifaces[i].Addrs()
		if addrErr != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if ok && ip.IsValid() {
				ips = append(ips, ip.Unmap())
			}
		}
	}
	for _, c := range clients {
		host, _, splitErr := net.SplitHostPort(c.Endpoint)
		if splitErr != nil {
			host = c.Endpoint
		}
		host = strings.Trim(host, "[]")
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			ips = append(ips, ip.Unmap())
		}
	}
	return ips, nil
}

func sameRoutes(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
