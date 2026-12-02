package goncrunner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gonc-gui/internal/httpdownload"
)

// TestVpnTransferE2E exercises the full VPN client-details + mutual file
// transfer path on the real p2p network: linkagent handshake identity/share
// announce, the server-side client registry, the loopback hub splice, and
// TLS-PSK file browsing/downloading in both directions.
//
// It starts real sessions over the public MQTT broker, so it is gated behind
// GONC_VPN_E2E=1 and skipped in normal builds.
func TestVpnTransferE2E(t *testing.T) {
	if os.Getenv("GONC_VPN_E2E") != "1" {
		t.Skip("GONC_VPN_E2E not set; skipping live p2p test")
	}
	if testing.Short() {
		t.Skip("skipping in -short mode")
	}

	password := "gonc-e2e-" + time.Now().Format("150405")
	// 引擎与本测试同进程运行：同机两实例的对端地址必然是本机 IP，链路会被
	// 引擎的自连守卫拒绝。测试显式豁免（生产环境不会设置该变量）。
	os.Setenv("GONC_ALLOW_LOCAL_LINKAGENT", "1")
	defer os.Unsetenv("GONC_ALLOW_LOCAL_LINKAGENT")
	serverDir := t.TempDir()
	clientDir := t.TempDir()
	downloadDir := t.TempDir()
	writeTestFile(t, filepath.Join(serverDir, "hello-server.txt"), "from server "+password)
	writeTestFile(t, filepath.Join(clientDir, "hello-client.txt"), "from client "+password)
	// 多文件 + 较大文件：并发下载走 hub/relay 的多条拼接连接。
	writeTestFile(t, filepath.Join(serverDir, "second.txt"), "second from server")
	writeTestFile(t, filepath.Join(clientDir, "second.txt"), "second from client")
	writeTestFile(t, filepath.Join(clientDir, "blob.bin"), strings.Repeat("x", 1<<20))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	server := New()
	serverEvents := make(chan Event, 256)
	err := server.Start(ctx, Request{
		Mode:        ModeVPNServer,
		Password:    password,
		UseUDP:      true,
		VPNTransfer: true,
		SharePaths:  []string{serverDir},
	}, chanSink(serverEvents, t, "server"), func(P2PStatusReport) {})
	if err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() {
		ok, _ := server.StopWait(10 * time.Second)
		if !ok {
			_ = server.Stop()
		}
	}()

	client := New()
	clientEvents := make(chan Event, 256)
	// 客户端不传 SharePaths（真实 GUI 的默认状态）：连接时零共享也必须
	// 通告出共享端点，文件稍后经 SetPaths 补加。
	err = client.Start(ctx, Request{
		Mode:        ModeVPNClient,
		Password:    password,
		UseUDP:      true,
		TunnelOnly:  true,
		VPNTransfer: true,
	}, chanSink(clientEvents, t, "client"), func(P2PStatusReport) {})
	if err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer func() {
		ok, _ := client.StopWait(10 * time.Second)
		if !ok {
			_ = client.Stop()
		}
	}()

	// Server must see the client with announced identity, then its share.
	stopDump := make(chan struct{})
	defer close(stopDump)
	go func() {
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stopDump:
				return
			case <-tick.C:
				t.Logf("registry: %+v", server.VpnServerClients())
			}
		}
	}()
	var clients []LinkClientInfo
	waitFor(t, 120*time.Second, "client appears in server registry with identity", func() bool {
		for _, c := range server.VpnServerClients() {
			if c.App != "" {
				clients = []LinkClientInfo{c}
				return true
			}
		}
		return false
	})
	waitFor(t, 30*time.Second, "client share endpoint reaches server registry", func() bool {
		clients = server.VpnServerClients()
		return len(clients) > 0 && clients[0].Share != ""
	})
	t.Logf("server registry: endpoint=%s app=%s host=%s os=%s share=%s networks=%v",
		clients[0].Endpoint, clients[0].App, clients[0].Hostname, clients[0].OS, clients[0].Share, clients[0].Networks)

	// Client must see the server's announced share endpoint in the ACK.
	waitFor(t, 30*time.Second, "client sees server share in ACK", func() bool {
		share, app, host := client.VpnServerShare()
		if share == "" {
			return false
		}
		t.Logf("server announce: share=%s app=%s host=%s", share, app, host)
		return true
	})

	// Traffic counters must be alive.
	waitFor(t, 30*time.Second, "traffic counters advance", func() bool {
		for _, c := range server.VpnServerClients() {
			if c.InBytes > 0 && c.OutBytes > 0 {
				return true
			}
		}
		return false
	})

	// Client adds files only AFTER connecting (SetPaths must update the live
	// listing the server will browse).
	if err := client.VpnTransferSetPaths([]string{clientDir}); err != nil {
		t.Fatalf("client SetPaths: %v", err)
	}

	// Client browses the server's files (via ACK share endpoint).
	browseAndDownload(t, ctx, "client->server", client, clientEvents, downloadDir, "hello-server.txt", "from server "+password, "")

	// Server browses the client's files (via registry share endpoint + hub).
	browseAndDownload(t, ctx, "server->client", server, serverEvents, downloadDir, "hello-client.txt", "from client "+password, "")
}

func browseAndDownload(t *testing.T, ctx context.Context, label string, runner *Runner, events chan Event, downloadDir, wantFile, wantContent string, ownerID string) {
	t.Helper()
	if err := runner.VpnTransferBrowsePeer(ownerID); err != nil {
		t.Fatalf("%s browse: %v", label, err)
	}
	defer runner.VpnTransferStopBrowse()

	var localURL string
	waitFor(t, 60*time.Second, label+" vpn_receive_ready", func() bool {
		select {
		case event := <-events:
			if event.Type == "vpn_receive_ready" && event.LocalURL != "" {
				localURL = event.LocalURL
			}
		default:
		}
		return localURL != ""
	})

	files, err := httpdownload.List(ctx, localURL, "/")
	if err != nil {
		t.Fatalf("%s list: %v", label, err)
	}
	found := false
	for _, f := range files {
		if f.Name == wantFile {
			found = true
		}
	}
	if !found {
		t.Fatalf("%s list missing %s: %+v", label, wantFile, files)
	}

	// 全量下载（不带过滤）：并发多条连接，覆盖 hub/relay 并行场景。
	d, err := httpdownload.New(httpdownload.Config{
		ServerURL:   localURL,
		SubPath:     "/",
		SaveDir:     downloadDir,
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("%s downloader: %v", label, err)
	}
	downloadCtx, cancelDownload := context.WithTimeout(ctx, 60*time.Second)
	defer cancelDownload()
	if err := d.Start(downloadCtx, func(httpdownload.Event) {}); err != nil {
		t.Fatalf("%s download: %v", label, err)
	}
	got, err := os.ReadFile(filepath.Join(downloadDir, wantFile))
	if err != nil {
		t.Fatalf("%s read downloaded file: %v", label, err)
	}
	if strings.TrimSpace(string(got)) != wantContent {
		t.Fatalf("%s downloaded content mismatch: %q", label, got)
	}
	blob, err := os.ReadFile(filepath.Join(downloadDir, "blob.bin"))
	if label == "server->client" {
		if err != nil {
			t.Fatalf("%s read blob.bin: %v", label, err)
		}
		if len(blob) != 1<<20 {
			t.Fatalf("%s blob.bin size mismatch: %d", label, len(blob))
		}
	}
	t.Logf("%s: downloaded %s OK (%d bytes)", label, wantFile, len(got))
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, what)
}

func chanSink(events chan Event, t *testing.T, side string) Sink {
	return func(event Event) {
		if event.Level != "progress" {
			t.Logf("[%s] %s/%s: %s", side, event.Type, event.Level, event.Message)
		}
		select {
		case events <- event:
		default:
		}
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestVpnTransferE2EProc runs the two ends as REAL separate processes, so the
// engine's instance-nonce guard is exercised exactly as in production: the
// same machine runs a linkagent server and a client, each with its own nonce.
// No GONC_ALLOW_LOCAL_LINKAGENT override is set for the children.
func TestVpnTransferE2EProc(t *testing.T) {
	if os.Getenv("GONC_VPN_E2E") != "1" {
		t.Skip("GONC_VPN_E2E not set; skipping live p2p test")
	}
	role := os.Getenv("GONC_E2E_CHILD_ROLE")
	if role == "" {
		runE2EChildren(t)
		return
	}
	runE2EChildRole(t, role)
}

func runE2EChildren(t *testing.T) {
	password := "gonc-e2ep-" + time.Now().Format("150405")
	serverDir, clientDir, downloadDir := t.TempDir(), t.TempDir(), t.TempDir()
	writeTestFile(t, filepath.Join(serverDir, "hello-server.txt"), "from server "+password)
	writeTestFile(t, filepath.Join(clientDir, "hello-client.txt"), "from client "+password)
	writeTestFile(t, filepath.Join(clientDir, "blob.bin"), strings.Repeat("y", 1<<20))

	base := os.Environ()
	strip := func(env []string, key string) []string {
		out := env[:0]
		for _, kv := range env {
			if !strings.HasPrefix(kv, key+"=") {
				out = append(out, kv)
			}
		}
		return out
	}
	childEnv := func(r string) []string {
		env := strip(base, "GONC_ALLOW_LOCAL_LINKAGENT")
		return append(env,
			"GONC_E2E_CHILD_ROLE="+r,
			"GONC_E2E_PW="+password,
			"GONC_E2E_SERVER_DIR="+serverDir,
			"GONC_E2E_CLIENT_DIR="+clientDir,
			"GONC_E2E_DOWNLOAD_DIR="+downloadDir,
		)
	}
	args := []string{"-test.run=TestVpnTransferE2EProc$", "-test.v", "-test.timeout=300s"}

	start := func(r string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = childEnv(r)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("stdout pipe: %v", err)
		}
		cmd.Stderr = cmd.Stdout // 会重复，仅用于调试；下面手动读 stdout
		_ = out
		return cmd
	}

	serverCmd := start("server")
	serverLog := &strings.Builder{}
	serverCmd.Stdout = serverLog
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start server child: %v", err)
	}
	defer func() {
		if serverCmd.Process != nil {
			_ = serverCmd.Process.Kill()
		}
	}()
	time.Sleep(3 * time.Second)

	clientCmd := start("client")
	clientLog := &strings.Builder{}
	clientCmd.Stdout = clientLog
	if err := clientCmd.Start(); err != nil {
		t.Fatalf("start client child: %v", err)
	}

	clientErr := make(chan error, 1)
	go func() { clientErr <- clientCmd.Wait() }()

	select {
	case err := <-clientErr:
		if err != nil {
			t.Fatalf("client child failed: %v\n--- client log ---\n%s\n--- server log ---\n%s", err, clientLog.String(), serverLog.String())
		}
	case <-time.After(280 * time.Second):
		t.Fatalf("client child timed out\n--- client log ---\n%s\n--- server log ---\n%s", clientLog.String(), serverLog.String())
	}

	done := make(chan error, 1)
	go func() { done <- serverCmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server child failed: %v\n--- server log ---\n%s", err, serverLog.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatalf("server child did not exit\n--- server log ---\n%s", serverLog.String())
	}
	t.Logf("two-process e2e OK")
}

func runE2EChildRole(t *testing.T, role string) {
	password := os.Getenv("GONC_E2E_PW")
	serverDir := os.Getenv("GONC_E2E_SERVER_DIR")
	clientDir := os.Getenv("GONC_E2E_CLIENT_DIR")
	downloadDir := os.Getenv("GONC_E2E_DOWNLOAD_DIR")
	if password == "" || serverDir == "" || clientDir == "" || downloadDir == "" {
		t.Fatalf("child env incomplete")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := make(chan Event, 256)
	report := func(P2PStatusReport) {}

	switch role {
	case "server":
		server := New()
		if err := server.Start(ctx, Request{
			Mode:        ModeVPNServer,
			Password:    password,
			UseUDP:      true,
			VPNTransfer: true,
			SharePaths:  []string{serverDir},
		}, chanSink(events, t, "server"), report); err != nil {
			t.Fatalf("server start: %v", err)
		}
		defer server.StopWait(10 * time.Second)
		waitFor(t, 150*time.Second, "client visible in registry with share", func() bool {
			for _, c := range server.VpnServerClients() {
				if c.App != "" && c.Share != "" && c.Hostname != "" {
					return true
				}
			}
			return false
		})
		// 服务端按 ownerID 定向浏览该客户端的共享（多客户端时的定向路径），
		// 并实际下载一个客户端文件验证双向链路。
		owner := ""
		for _, c := range server.VpnServerClients() {
			if c.App != "" && c.Share != "" {
				owner = c.OwnerID
				break
			}
		}
		if owner == "" {
			t.Fatalf("registry has no client owner id to browse")
		}
		browseAndDownload(t, ctx, "server->client(by-owner)", server, events, downloadDir, "hello-client.txt", "from client "+password, owner)
		time.Sleep(20 * time.Second) // 给客户端浏览/下载留时间
	case "client":
		client := New()
		if err := client.Start(ctx, Request{
			Mode:        ModeVPNClient,
			Password:    password,
			UseUDP:      true,
			TunnelOnly:  true,
			VPNTransfer: true,
			SharePaths:  []string{clientDir},
		}, chanSink(events, t, "client"), report); err != nil {
			t.Fatalf("client start: %v", err)
		}
		defer client.StopWait(10 * time.Second)
		waitFor(t, 150*time.Second, "server share announced in ACK", func() bool {
			share, _, _ := client.VpnServerShare()
			return share != ""
		})
		browseAndDownload(t, ctx, "client->server", client, events, downloadDir, "hello-server.txt", "from server "+password, "")
		// 保持会话存活给服务端子进程的按-owner 浏览留时间：客户端一退，
		// 隧道收线会把服务端正在进行的浏览/下载一并掐断。
		time.Sleep(60 * time.Second)
	default:
		t.Fatalf("unknown role %q", role)
	}
}
