package goncrunner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v2/goncembed"
)

// LinkClientInfo mirrors goncembed.LinkClientInfo for app bindings.
type LinkClientInfo = goncembed.LinkClientInfo

// transferKey derives the file-share TLS-PSK key from the VPN passphrase so
// both peers compute the same secret without exchanging it.
func transferKey(passphrase string) string {
	sum := sha256.Sum256([]byte("gonc-vpn-fileshare:v1:" + passphrase))
	return hex.EncodeToString(sum[:])
}

// appIdentity returns the announce string for the handshake, e.g.
// "gonc-gui/1.3.8".
func appIdentity() string {
	version := ""
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			version = strings.TrimPrefix(v, "v")
		}
	}
	if version == "" {
		return "gonc-gui"
	}
	return "gonc-gui/" + version
}

// primaryLANIP returns this machine's first global unicast IPv4 (falls back
// to IPv6, then "") for share endpoint announcements.
func primaryLANIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	fallback := ""
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
			continue
		}
		if v4 := ipnet.IP.To4(); v4 != nil {
			return v4.String()
		}
		if fallback == "" {
			fallback = ipnet.IP.String()
		}
	}
	return fallback
}

// vpnTransfer manages the file-transfer services attached to a VPN session:
// a TLS-PSK share server for this end's files, the handshake announce for the
// peer, and on-demand browsing of the peer's share through a local relay.
type vpnTransfer struct {
	parent context.Context
	key    string

	mu         sync.Mutex
	source     *dynamicFileSource
	share      *goncembed.Session
	shareReady chan string
	announce   string // "lanIP:port" announced in the link handshake
	receive    *goncembed.Session
	relay      *shareRelay
	stopped    bool
	sink       Sink
}

func newVpnTransfer(parent context.Context, req Request, sink Sink) *vpnTransfer {
	// 空路径是常态（用户连接时还没选文件）：先起空共享，稍后经 SetPaths
	// 更新列表；坏路径同理降级为空共享，不阻断 VPN 启动。
	source, err := newDynamicFileSource(req.SharePaths)
	if err != nil {
		source, _ = newDynamicFileSource(nil)
	}
	return &vpnTransfer{
		parent:     parent,
		key:        transferKey(req.Password),
		source:     source,
		shareReady: make(chan string, 1),
		sink:       sink,
	}
}

// freeTCPPort reserves an ephemeral TCP port and releases it for the engine
// to bind.
func freeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		return addr.Port, nil
	}
	return 0, fmt.Errorf("unexpected listener address %s", ln.Addr())
}

// start brings up the share server and returns the announce endpoint handed
// to the peer ("lanIP:port"). It is tolerant of failures: a nil announce
// means file transfer is unavailable but the VPN still runs.
func (t *vpnTransfer) start() string {
	if t == nil {
		return ""
	}
	// The engine's direct-session validation requires an explicit port, so
	// reserve a free one here instead of passing :0.
	port, err := freeTCPPort()
	if err != nil {
		emit(t.sink, "vpn_transfer", "warn", fmt.Sprintf("file share server unavailable: %v", err))
		return ""
	}
	shareCB := &shareCallback{transfer: t}
	session, err := goncembed.StartDirectShareSource(t.source, fmt.Sprintf("0.0.0.0:%d", port), t.key, shareCB)
	if err != nil {
		emit(t.sink, "vpn_transfer", "warn", fmt.Sprintf("file share server unavailable: %v", err))
		return ""
	}
	t.mu.Lock()
	t.share = session
	t.mu.Unlock()
	var listenAddr string
	select {
	case listenAddr = <-t.shareReady:
	case <-time.After(5 * time.Second):
		emit(t.sink, "vpn_transfer", "warn", "file share server did not report a listen address")
		return ""
	}
	_, boundPort, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return ""
	}
	announce := ""
	if ip := primaryLANIP(); ip != "" {
		announce = net.JoinHostPort(ip, boundPort)
	}
	t.mu.Lock()
	t.announce = announce
	t.mu.Unlock()
	emit(t.sink, "vpn_transfer", "info", fmt.Sprintf("file share ready at %s", announce))
	return announce
}

func (t *vpnTransfer) announceEndpoint() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.announce
}

// SetPaths updates the files this end offers to the peer.
func (t *vpnTransfer) SetPaths(paths []string) error {
	if t == nil || t.source == nil {
		return fmt.Errorf("file transfer is not active")
	}
	return t.source.UpdatePaths(paths)
}

// SharePathsSummary returns the current share description for the UI.
func (t *vpnTransfer) SharePathsSummary() string {
	if t == nil || t.source == nil {
		return ""
	}
	return t.source.Description()
}

// BrowsePeer starts a local relay towards the peer's share endpoint and a
// receive session over it; the receive session's loopback browse URL is
// emitted as a "vpn_receive_ready" event. targetEmpty means the caller had no
// announced endpoint; dialTarget selects the transport.
func (t *vpnTransfer) BrowsePeer(target string, dialer func(target string) (net.Conn, error)) error {
	if t == nil {
		return fmt.Errorf("file transfer is not active")
	}
	if target == "" {
		return fmt.Errorf("peer did not announce a share endpoint (older version?)")
	}
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return fmt.Errorf("file transfer is not active")
	}
	if t.receive != nil {
		t.mu.Unlock()
		return fmt.Errorf("already browsing the peer's files")
	}
	t.mu.Unlock()

	relay, err := startShareRelay(func() (net.Conn, error) { return dialer(target) })
	if err != nil {
		return err
	}
	browseCB := &browseCallback{transfer: t, relay: relay}
	session, err := goncembed.StartDirectReceive(net.JoinHostPort("127.0.0.1", relay.port), t.key, browseCB)
	if err != nil {
		relay.stop()
		return err
	}
	t.mu.Lock()
	t.relay, t.receive = relay, session
	t.mu.Unlock()
	return nil
}

// StopBrowse tears down the active browse session and relay.
func (t *vpnTransfer) StopBrowse() {
	if t == nil {
		return
	}
	t.mu.Lock()
	receive, relay := t.receive, t.relay
	t.receive, t.relay = nil, nil
	t.mu.Unlock()
	if receive != nil {
		receive.Stop()
	}
	if relay != nil {
		relay.stop()
	}
}

// stop tears everything down with the VPN session.
func (t *vpnTransfer) stop() {
	if t == nil {
		return
	}
	t.StopBrowse()
	t.mu.Lock()
	share := t.share
	t.share = nil
	t.stopped = true
	t.mu.Unlock()
	if share != nil {
		share.Stop()
	}
}

// DialPeerShare connects to the peer's share endpoint. The linkagent hub is
// preferred when available (reaches client-side subnets via splice); a plain
// dial follows, which full-tunnel routes and on-LAN setups both satisfy.
func (r *Runner) DialPeerShare(target string) (net.Conn, error) {
	hub := r.VpnLinkHubAddr()
	if hub != "" {
		if conn, err := dialHub(hub, target); err == nil {
			return conn, nil
		} else {
			emit(r.currentSink(), "vpn_transfer", "warn", fmt.Sprintf("hub dial to %s failed: %v; trying direct", target, err))
		}
	}
	return net.DialTimeout("tcp", target, 12*time.Second)
}

func dialHub(hub, target string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", hub, 5*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "tcp://%s\n", target); err != nil {
		conn.Close()
		return nil, err
	}
	line, err := readShortLine(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	if !strings.HasPrefix(line, "OK") {
		conn.Close()
		return nil, fmt.Errorf("hub refused %s: %s", target, strings.TrimSpace(line))
	}
	return conn, nil
}

func readShortLine(conn net.Conn) (string, error) {
	buf := make([]byte, 0, 128)
	one := make([]byte, 1)
	for len(buf) < 256 {
		n, err := conn.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, one[0])
			continue
		}
		if err != nil {
			return string(buf), err
		}
	}
	return string(buf), fmt.Errorf("hub response line too long")
}

// shareRelay is a loopback TCP relay: every accepted conn is bridged to one
// upstream conn from dial(), letting the engine's TLS-PSK receive client run
// end-to-end through transports it cannot dial itself.
type shareRelay struct {
	ln     net.Listener
	port   string
	dial   func() (net.Conn, error)
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func startShareRelay(dial func() (net.Conn, error)) (*shareRelay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &shareRelay{ln: ln, port: strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), dial: dial, conns: make(map[net.Conn]struct{})}
	go r.acceptLoop()
	return r, nil
}

func (r *shareRelay) acceptLoop() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(c)
	}
}

func (r *shareRelay) handle(c net.Conn) {
	upstream, err := r.dial()
	if err != nil {
		c.Close()
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		c.Close()
		upstream.Close()
		return
	}
	r.conns[c] = struct{}{}
	r.conns[upstream] = struct{}{}
	r.mu.Unlock()
	go func() {
		pumpIdle(upstream, c)
		upstream.Close()
		c.Close()
	}()
	pumpIdle(c, upstream)
	r.mu.Lock()
	delete(r.conns, c)
	delete(r.conns, upstream)
	r.mu.Unlock()
	c.Close()
	upstream.Close()
}

// relayIdleTimeout is how long a relayed connection may stay silent before it
// is torn down. A peer that quits mid-download leaves the TCP path hanging
// (no FIN through a dead tunnel): without this deadline the io.Copy pairs and
// the download above them block forever — the "0% progress / unresponsive
// app" field symptom. Active transfers refresh the deadline on every read.
const relayIdleTimeout = 75 * time.Second

// pumpIdle copies src→dst, aborting when the connection is idle longer than
// relayIdleTimeout. Unlike io.Copy it refreshes a read deadline before every
// read, so a silently dead path (peer process killed, tunnel dropped) errors
// out instead of hanging forever.
func pumpIdle(dst net.Conn, src net.Conn) (written int64, err error) {
	buf := make([]byte, 32*1024)
	for {
		if t, ok := src.(*net.TCPConn); ok {
			_ = t.SetReadDeadline(time.Now().Add(relayIdleTimeout))
		} else {
			_ = src.SetReadDeadline(time.Now().Add(relayIdleTimeout))
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			w, writeErr := dst.Write(buf[:n])
			written += int64(w)
			if writeErr != nil {
				return written, writeErr
			}
		}
		if readErr != nil {
			// Idle-timeout (deadline exceeded) and normal EOF both end the
			// pump; report them so callers can log distinctly if needed.
			return written, readErr
		}
	}
}

func (r *shareRelay) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	r.ln.Close()
	for c := range r.conns {
		c.Close()
	}
}

// shareCallback adapts the share server session events into the runner sink.
type shareCallback struct {
	transfer *vpnTransfer
}

func (c *shareCallback) Event(level string, message string) {}

func (c *shareCallback) Ready(endpoint string) {
	select {
	case c.transfer.shareReady <- endpoint:
	default:
	}
}

func (c *shareCallback) P2PReport(topic string, side string, status string, network string, mode string, peer string, timestamp int64, pid int) {
}

func (c *shareCallback) Stopped(exitCode int) {}

func (c *shareCallback) Error(message string) {
	emit(c.transfer.sink, "vpn_transfer", "warn", message)
}

// browseCallback forwards the receive session's Ready (loopback browse URL)
// into the sink so the frontend can open the peer's file list.
type browseCallback struct {
	transfer *vpnTransfer
	relay    *shareRelay
}

func (c *browseCallback) Event(level string, message string) {}

func (c *browseCallback) Ready(endpoint string) {
	sink := c.transfer.sink
	if sink != nil {
		event := newEvent("vpn_receive_ready", "info", "peer file list is ready")
		event.LocalURL = endpoint
		sink(event)
	}
}

func (c *browseCallback) P2PReport(topic string, side string, status string, network string, mode string, peer string, timestamp int64, pid int) {
}

func (c *browseCallback) Stopped(exitCode int) {
	c.transfer.StopBrowse()
}

func (c *browseCallback) Error(message string) {
	emit(c.transfer.sink, "vpn_transfer", "warn", message)
}

// localHostname returns the machine hostname for handshake announcements.
func localHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}

func (r *Runner) currentTransfer() *vpnTransfer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.transfer
}

func (r *Runner) currentSink() Sink {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sink
}

// VpnServerClients returns the linkagent's connected-client snapshot
// (endpoint, announced identity/networks, connect time, live traffic).
func (r *Runner) VpnServerClients() []LinkClientInfo {
	return goncembed.LinkClientsSnapshot()
}

// VpnLinkHubAddr returns the linkagent loopback hub endpoint, if up.
func (r *Runner) VpnLinkHubAddr() string {
	r.mu.Lock()
	session := r.session
	r.mu.Unlock()
	type hubSession interface{ LinkHubAddr() string }
	if s, ok := session.(hubSession); ok {
		return s.LinkHubAddr()
	}
	return ""
}

// VpnServerShare returns the share endpoint/identity the VPN server
// announced in its ACK (client side).
func (r *Runner) VpnServerShare() (string, string, string) {
	r.mu.Lock()
	session := r.session
	r.mu.Unlock()
	type serverSession interface {
		ServerShare() string
		ServerInfo() (string, string)
	}
	if s, ok := session.(serverSession); ok {
		share := s.ServerShare()
		app, host := s.ServerInfo()
		return share, app, host
	}
	return "", "", ""
}

// VpnTransferSetPaths updates the files offered to the peer.
func (r *Runner) VpnTransferSetPaths(paths []string) error {
	return r.currentTransfer().SetPaths(paths)
}

// VpnTransferSummary describes this end's share list for the UI.
func (r *Runner) VpnTransferSummary() string {
	return r.currentTransfer().SharePathsSummary()
}

// VpnTransferBrowsePeer opens the peer's file list through a local relay.
// ownerID 非空时浏览指定客户端的共享（服务端多客户端场景）；为空时沿用
// 旧行为：优先服务端 ACK 通告，否则任取注册表中第一个带共享的客户端。
func (r *Runner) VpnTransferBrowsePeer(ownerID string) error {
	target := ""
	if ownerID != "" {
		for _, c := range goncembed.LinkClientsSnapshot() {
			if c.OwnerID == ownerID {
				target = c.Share
				break
			}
		}
		if target == "" {
			return fmt.Errorf("client %s is not connected (or has no share)", ownerID)
		}
	} else {
		share, _, _ := r.VpnServerShare()
		target = share
		if target == "" {
			// The server may not have announced in the ACK: fall back to the
			// registry snapshot (server side knows each client's share endpoint).
			for _, c := range goncembed.LinkClientsSnapshot() {
				if c.Share != "" {
					target = c.Share
					break
				}
			}
		}
	}
	return r.currentTransfer().BrowsePeer(target, r.DialPeerShare)
}

// VpnTransferStopBrowse closes the peer browse session.
func (r *Runner) VpnTransferStopBrowse() {
	r.currentTransfer().StopBrowse()
}
