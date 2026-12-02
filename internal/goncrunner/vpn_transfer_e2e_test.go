package goncrunner

import (
	"context"
	"os"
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
	browseAndDownload(t, ctx, "client->server", client, clientEvents, downloadDir, "hello-server.txt", "from server "+password)

	// Server browses the client's files (via registry share endpoint + hub).
	browseAndDownload(t, ctx, "server->client", server, serverEvents, downloadDir, "hello-client.txt", "from client "+password)
}

func browseAndDownload(t *testing.T, ctx context.Context, label string, runner *Runner, events chan Event, downloadDir, wantFile, wantContent string) {
	t.Helper()
	if err := runner.VpnTransferBrowsePeer(); err != nil {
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

	d, err := httpdownload.New(httpdownload.Config{
		ServerURL:   localURL,
		SubPath:     "/",
		SaveDir:     downloadDir,
		IncludePaths: []string{wantFile},
		Concurrency: 2,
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
