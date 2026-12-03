package goncrunner

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v2/goncembed"
)

type fakeReverseHelper struct {
	mu      sync.Mutex
	starts  []string
	updates [][]string
	stopped bool
	closed  bool
}

func (f *fakeReverseHelper) ReverseStart(hubAddr string, routes []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, hubAddr+"|"+joinRoutes(routes))
	return nil
}
func (f *fakeReverseHelper) ReverseRoutes(routes []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, routes)
	return nil
}
func (f *fakeReverseHelper) ReverseStop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
	return nil
}
func (f *fakeReverseHelper) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func joinRoutes(routes []string) string {
	out := ""
	for i, r := range routes {
		if i > 0 {
			out += ","
		}
		out += r
	}
	return out
}

func TestManageReverseAccessLifecycle(t *testing.T) {
	done := make(chan struct{})
	fakeHelper := &fakeReverseHelper{}
	snapshots := [][]goncembed.LinkClientInfo{
		{}, // 第 1 轮：无客户端
		{   // 第 2 轮：a 的网段被保护地址整段剔除，b 正常 → 只启动 b 的网段
			{OwnerID: "a", Endpoint: "59.1.2.3:40000", Networks: []string{"192.168.10.0/24"}, AllowReverse: true},
			{OwnerID: "b", Endpoint: "59.1.2.4:40001", Networks: []string{"192.168.20.0/24"}, AllowReverse: true},
		},
		{   // 第 3 轮：新增授权客户端 d → 更新路由；未授权的 c 始终被排除
			{OwnerID: "a", Endpoint: "59.1.2.3:40000", Networks: []string{"192.168.10.0/24"}, AllowReverse: true},
			{OwnerID: "b", Endpoint: "59.1.2.4:40001", Networks: []string{"192.168.20.0/24"}, AllowReverse: true},
			{OwnerID: "c", Endpoint: "59.1.2.5:40002", Networks: []string{"172.16.0.0/16"}, AllowReverse: false},
			{OwnerID: "d", Endpoint: "59.1.2.6:40003", Networks: []string{"192.168.30.0/24"}, AllowReverse: true},
		},
	}
	call := 0
	var mu sync.Mutex
	actions := reverseActions{
		snapshotClients: func() []goncembed.LinkClientInfo {
			mu.Lock()
			defer mu.Unlock()
			if call >= len(snapshots) {
				call++
				close(done)
				return nil
			}
			i := call
			call++
			return snapshots[i]
		},
		reverseHubAddr: func() string { return "127.0.0.1:45990" },
		ensureHelper:   func() (reverseHelper, error) { return fakeHelper, nil },
		startReverse: func(h reverseHelper, hubAddr string, routes []string) error {
			return h.ReverseStart(hubAddr, routes)
		},
		updateRoutes: func(h reverseHelper, routes []string) error {
			return h.ReverseRoutes(routes)
		},
		stopReverse: func(h reverseHelper) error { return h.ReverseStop() },
		closeHelper: func(h reverseHelper) { _ = h.Close() },
		protectedIPs: func([]goncembed.LinkClientInfo) ([]netip.Addr, error) {
			// 模拟本机地址：落在 192.168.10.0/24 内 → 该网段必须被剔除
			return []netip.Addr{netip.AddrFrom4([4]byte{192, 168, 10, 4})}, nil
		},
		pollInterval: 20 * time.Millisecond,
	}

	finished := make(chan struct{})
	go func() {
		manageReverseAccess(context.Background(), done, nil, actions)
		close(finished)
	}()

	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatalf("manager did not finish")
	}

	fakeHelper.mu.Lock()
	defer fakeHelper.mu.Unlock()
	if len(fakeHelper.starts) != 1 {
		t.Fatalf("want exactly one ReverseStart, got %v", fakeHelper.starts)
	}
	// 启动时：192.168.10.0/24 因覆盖保护地址被剔除；只剩 b 的网段。
	if fakeHelper.starts[0] != "127.0.0.1:45990|192.168.20.0/24" {
		t.Fatalf("unexpected start: %q", fakeHelper.starts[0])
	}
	if len(fakeHelper.updates) != 1 {
		t.Fatalf("want exactly one ReverseRoutes update, got %d", len(fakeHelper.updates))
	}
	// 更新：新授权客户端 d 的网段并入，a 的网段仍被剔除，c（未授权）不参与。
	if joinRoutes(fakeHelper.updates[0]) != "192.168.20.0/24,192.168.30.0/24" {
		t.Fatalf("unexpected update: %q", joinRoutes(fakeHelper.updates[0]))
	}
	if !fakeHelper.stopped || !fakeHelper.closed {
		t.Fatalf("session end must stop and close the helper (stopped=%v closed=%v)", fakeHelper.stopped, fakeHelper.closed)
	}
}

func TestManageReverseAccessHelperFailureNoticesOnce(t *testing.T) {
	done := make(chan struct{})
	attempts := 0
	var mu sync.Mutex
	actions := reverseActions{
		snapshotClients: func() []goncembed.LinkClientInfo {
			return []goncembed.LinkClientInfo{
				{OwnerID: "a", Endpoint: "59.1.2.3:40000", Networks: []string{"192.168.10.0/24"}, AllowReverse: true},
			}
		},
		reverseHubAddr: func() string { return "127.0.0.1:45990" },
		ensureHelper: func() (reverseHelper, error) {
			mu.Lock()
			defer mu.Unlock()
			attempts++
			if attempts >= 3 {
				close(done)
			}
			return nil, errors.New("administrator permission was cancelled")
		},
		protectedIPs: func([]goncembed.LinkClientInfo) ([]netip.Addr, error) { return nil, nil },
		pollInterval: 20 * time.Millisecond,
	}
	finished := make(chan struct{})
	go func() {
		manageReverseAccess(context.Background(), done, nil, actions)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatalf("manager did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 3 {
		t.Fatalf("want 3 ensureHelper attempts, got %d", attempts)
	}
}

func TestPlanReverseRoutes(t *testing.T) {
	protected := []netip.Addr{
		netip.AddrFrom4([4]byte{192, 168, 30, 7}), // 本机地址
		netip.AddrFrom4([4]byte{59, 1, 2, 3}),     // 打洞端点
	}
	clients := []goncembed.LinkClientInfo{
		{Networks: []string{"192.168.10.0/24", "10.0.0.5", "fd00::/64", "bogus"}, AllowReverse: true},
		{Networks: []string{"192.168.30.0/24", "10.0.0.5/32"}, AllowReverse: true},   // 覆盖本机地址 + 重复
		{Networks: []string{"172.16.0.0/16"}, AllowReverse: false},                    // 未授权
		{Networks: []string{"59.0.0.0/8"}},                                            // 无 AllowReverse 字段时 snapshot 已带
	}
	routes, skipped := planReverseRoutes(clients, protected)
	want := []string{"10.0.0.5/32", "192.168.10.0/24"}
	if len(routes) != len(want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}
	for i := range want {
		if routes[i] != want[i] {
			t.Fatalf("routes = %v, want %v", routes, want)
		}
	}
	if len(skipped) < 3 {
		t.Fatalf("expected skipped notes for IPv6/invalid/overlap, got %v", skipped)
	}
}
