// Command webtest exposes gonc-gui's VPN client backend (internal/goncrunner)
// over a small local web UI so the tunnel to a VPN server can be exercised
// without the desktop app: TunnelOnly means no system VPN routes, no elevated
// helper and no adapter — just the P2P tunnel plus a local SOCKS5 endpoint,
// then real connectivity probes through that endpoint.
//
// Build:  go build -tags gonc_noexec -o bin/webvpntest.exe ./cmd/webtest
// Run:    bin\webvpntest.exe -listen 127.0.0.1:8799 -password <server-passphrase>
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"gonc-gui/internal/goncrunner"
)

type hub struct {
	mu           sync.Mutex
	events       []goncrunner.Event // ring buffer of runner + probe events
	state        string             // idle | starting | ready | lost
	socks5       string             // endpoint reported by Ready
	running      bool
	stoppedByUs  bool // set before a user-initiated stop so exit handling stays "idle"
}

const maxEvents = 600

func (h *hub) add(e goncrunner.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, e)
	if len(h.events) > maxEvents {
		copy(h.events, h.events[len(h.events)-maxEvents:])
		h.events = h.events[:maxEvents]
	}
}

func (h *hub) logf(level, format string, args ...any) {
	h.add(goncrunner.Event{
		Type: "log", Level: level, Time: time.Now().Format("15:04:05"),
		Message: fmt.Sprintf(format, args...),
	})
}

func (h *hub) snapshot() (events []goncrunner.Event, state, socks string, running bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]goncrunner.Event, len(h.events))
	copy(out, h.events)
	return out, h.state, h.socks5, h.running
}

func (h *hub) setState(state string) {
	h.mu.Lock()
	h.state = state
	h.mu.Unlock()
}

// setReady records the tunnel's SOCKS5 endpoint (the runner reports it as a
// "socks5" event with LocalURL set once the link is fully established).
func (h *hub) setReady(endpoint string) {
	h.mu.Lock()
	h.socks5 = endpoint
	h.state = "ready"
	h.mu.Unlock()
}

// setEnded marks the session as no longer running. A user-initiated stop stays
// "idle"; an unexpected exit after the tunnel was up becomes "lost".
func (h *hub) setEnded() {
	h.mu.Lock()
	h.running = false
	switch {
	case h.stoppedByUs:
		h.state = "idle"
	case h.state == "ready" || h.socks5 != "":
		h.state = "lost"
	default:
		h.state = "idle"
	}
	h.mu.Unlock()
}

// sink feeds every runner event into the log ring and drives the state machine.
// runner.Start returns as soon as the session is spawned, so session lifetime
// is tracked purely through these events.
func (t *tester) sink(e goncrunner.Event) {
	t.hub.add(e)
	switch e.Type {
	case "socks5":
		if e.LocalURL != "" {
			t.hub.setReady(e.LocalURL)
			t.hub.logf("info", "Tunnel established; SOCKS5 endpoint %s", e.LocalURL)
		}
	case "status":
		msg := e.Message
		if strings.Contains(msg, "transfer stopped") ||
			strings.Contains(msg, "transfer finished") ||
			strings.Contains(msg, "gonc exited with code") {
			t.hub.setEnded()
		}
	}
}

type tester struct {
	mu     sync.Mutex
	hub    *hub
	run    *goncrunner.Runner
	cancel context.CancelFunc
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8799", "web UI listen address")
	password := flag.String("password", "", "VPN server passphrase (also settable via POST /api/start)")
	useUDP := flag.Bool("udp", false, "prefer UDP transport for the P2P tunnel")
	local := flag.String("local", "", "pass -local <value> to the engine (interface pinning experiment)")
	flag.Parse()

	t := &tester{hub: &hub{state: "idle"}}

	mux := http.NewServeMux()
	mux.HandleFunc("/", t.page)
	mux.HandleFunc("/api/start", t.startHandler(*password, *useUDP, *local))
	mux.HandleFunc("/api/stop", t.stopHandler)
	mux.HandleFunc("/api/state", t.stateHandler)
	mux.HandleFunc("/api/test", t.testHandler)

	log.Printf("gonc VPN tunnel web test listening on http://%s", *listen)
	log.Fatal((&http.Server{Addr: *listen, Handler: mux}).ListenAndServe())
}

func (t *tester) page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, pageHTML)
}

func (t *tester) startHandler(defaultPassword string, defaultUDP bool, defaultLocal string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		pass := r.FormValue("password")
		if pass == "" {
			pass = defaultPassword
		}
		if pass == "" {
			http.Error(w, "missing password", http.StatusBadRequest)
			return
		}
		udp := defaultUDP
		if v := r.FormValue("udp"); v != "" {
			udp = v == "1" || v == "true" || v == "on"
		}

		t.hub.mu.Lock()
		if t.hub.running {
			t.hub.mu.Unlock()
			http.Error(w, "a tunnel is already running; stop it first", http.StatusConflict)
			return
		}
		t.hub.running = true
		t.hub.stoppedByUs = false
		t.hub.state = "starting"
		t.hub.events = nil
		t.hub.socks5 = ""
		t.hub.mu.Unlock()

		run := goncrunner.New()
		ctx, cancel := context.WithCancel(context.Background())
		t.mu.Lock()
		t.run, t.cancel = run, cancel
		t.mu.Unlock()

		req := goncrunner.Request{
			Mode:       goncrunner.ModeVPNClient,
			Password:   pass,
			UseUDP:     udp,
			TunnelOnly: true, // never touch system routes from the test bench
		}
		if v := strings.TrimSpace(defaultLocal); v != "" {
			req.ExtraArgs = "-local " + v
		}
		t.hub.logf("info", "Starting VPN client tunnel (TunnelOnly, no system VPN)…")
		go func() {
			// Start spawns the session and returns early; the session keeps
			// running until /api/stop. Lifetime shows up via sink events
			// ("socks5" ready, "transfer stopped/finished", exit codes).
			err := run.Start(ctx, req, t.sink, func(goncrunner.P2PStatusReport) {})
			if err == nil {
				t.hub.logf("info", "Session handed off to the runner; waiting for the SOCKS5 endpoint…")
				return
			}
			// Start failed synchronously — nothing is running.
			t.mu.Lock()
			if t.run == run {
				t.run, t.cancel = nil, nil
			}
			t.mu.Unlock()
			if !errors.Is(err, context.Canceled) {
				t.hub.logf("error", "tunnel start failed: %v", err)
			} else {
				t.hub.logf("info", "tunnel start cancelled")
			}
			t.hub.setEnded()
		}()
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintln(w, "started")
	}
}

func (t *tester) stopHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	t.mu.Lock()
	run, cancel := t.run, t.cancel
	t.run, t.cancel = nil, nil
	t.mu.Unlock()
	if run == nil {
		fmt.Fprintln(w, "not running")
		return
	}
	t.hub.mu.Lock()
	t.hub.stoppedByUs = true
	t.hub.mu.Unlock()
	cancel()
	ok, err := run.StopWait(8 * time.Second)
	if err != nil {
		t.hub.logf("warn", "stop: %v", err)
	}
	// The "transfer stopped" status event also lands via the sink; make the
	// state deterministic even if that event raced with StopWait returning.
	t.hub.setEnded()
	fmt.Fprintf(w, "stopped (graceful=%v)", ok)
}

func (t *tester) stateHandler(w http.ResponseWriter, r *http.Request) {
	events, state, socks, running := t.hub.snapshot()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"state":   state,
		"socks5":  socks,
		"running": running,
		"events":  events,
	})
}

func (t *tester) testHandler(w http.ResponseWriter, r *http.Request) {
	_, state, socks, _ := t.hub.snapshot()
	w.Header().Set("Content-Type", "application/json")
	if state != "ready" || socks == "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "tunnel not ready; no SOCKS5 endpoint yet"})
		return
	}
	results := probeThroughSocks(t.hub, socks)
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

// ---- connectivity probes over the tunnel's SOCKS5 endpoint ----

type probeResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Millis int64  `json:"millis"`
}

func probeThroughSocks(h *hub, endpoint string) []probeResult {
	if _, _, err := socksHostPort(endpoint); err != nil {
		return []probeResult{{Name: "endpoint", Detail: err.Error()}}
	}
	var out []probeResult
	out = append(out, probe(h, "TCP 114.114.114.114:53", "114.114.114.114", 53, func(c net.Conn) (string, error) {
		return "connected", nil
	}))
	out = append(out, probe(h, "DNS-TCP 223.5.5.5:53 (baidu.com A)", "223.5.5.5", 53, dnsProbe("www.baidu.com")))
	out = append(out, probe(h, "HTTP www.baidu.com:80", "www.baidu.com", 80, httpProbe("www.baidu.com", "/")))
	out = append(out, probe(h, "HTTP www.msftconnecttest.com:80", "www.msftconnecttest.com", 80, httpProbe("www.msftconnecttest.com", "/connecttest.txt")))
	return out
}

func socksHostPort(endpoint string) (string, int, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", 0, err
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// socksDial performs a minimal SOCKS5 CONNECT (no auth) and returns the tunnel.
func socksDial(proxyHost string, proxyPort int, dstHost string, dstPort int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(proxyHost, strconv.Itoa(proxyPort)), 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	buf := make([]byte, 2)
	if _, err := ioReadFull(c, buf); err != nil {
		c.Close()
		return nil, fmt.Errorf("greeting: %w", err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("greeting rejected: method=0x%02x", buf[1])
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(dstHost))}
	req = append(req, dstHost...)
	req = append(req, byte(dstPort>>8), byte(dstPort))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	rep := make([]byte, 4)
	if _, err := ioReadFull(c, rep); err != nil {
		c.Close()
		return nil, fmt.Errorf("connect reply: %w", err)
	}
	if rep[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("CONNECT failed: code 0x%02x", rep[1])
	}
	switch rep[3] {
	case 0x01: // IPv4
		skip := make([]byte, 6)
		if _, err := ioReadFull(c, skip); err != nil {
			c.Close()
			return nil, err
		}
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := ioReadFull(c, l); err != nil {
			c.Close()
			return nil, err
		}
		skip := make([]byte, int(l[0])+2)
		if _, err := ioReadFull(c, skip); err != nil {
			c.Close()
			return nil, err
		}
	case 0x04: // IPv6
		skip := make([]byte, 18)
		if _, err := ioReadFull(c, skip); err != nil {
			c.Close()
			return nil, err
		}
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

func ioReadFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func probe(h *hub, name, host string, port int, body func(net.Conn) (string, error)) probeResult {
	_, _, socks, _ := h.snapshot()
	proxyHost, proxyPort, err := socksHostPort(socks)
	if err != nil {
		return probeResult{Name: name, Detail: err.Error()}
	}
	start := time.Now()
	c, err := socksDial(proxyHost, proxyPort, host, port)
	if err != nil {
		return probeResult{Name: name, Detail: err.Error()}
	}
	defer c.Close()
	detail, err := body(c)
	ms := time.Since(start).Milliseconds()
	res := probeResult{Name: name, Millis: ms}
	if err != nil {
		res.Detail = err.Error()
		h.logf("error", "probe %s FAILED: %v (%dms)", name, err, ms)
	} else {
		res.OK = true
		res.Detail = detail
		h.logf("info", "probe %s OK: %s (%dms)", name, detail, ms)
	}
	return res
}

func httpProbe(host, path string) func(net.Conn) (string, error) {
	return func(c net.Conn) (string, error) {
		req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: gonc-webtest\r\nConnection: close\r\n\r\n", path, host)
		if _, err := c.Write([]byte(req)); err != nil {
			return "", err
		}
		buf := make([]byte, 512)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := c.Read(buf)
		if err != nil && n == 0 {
			return "", err
		}
		head := string(buf[:n])
		lines := strings.SplitN(head, "\r\n", 2)
		status := lines[0]
		if !strings.HasPrefix(status, "HTTP/1.") {
			return "", fmt.Errorf("unexpected response: %q", status)
		}
		return status, nil
	}
}

func dnsProbe(name string) func(net.Conn) (string, error) {
	return func(c net.Conn) (string, error) {
		q := buildQuery(name)
		buf := make([]byte, 2)
		binary.BigEndian.PutUint16(buf, uint16(len(q)))
		if _, err := c.Write(append(buf, q...)); err != nil {
			return "", err
		}
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := ioReadFull(c, buf); err != nil {
			return "", fmt.Errorf("dns length: %w", err)
		}
		msg := make([]byte, binary.BigEndian.Uint16(buf))
		if _, err := ioReadFull(c, msg); err != nil {
			return "", fmt.Errorf("dns body: %w", err)
		}
		if len(msg) < 12 {
			return "", fmt.Errorf("dns reply too short")
		}
		flags := binary.BigEndian.Uint16(msg[2:4])
		an := binary.BigEndian.Uint16(msg[6:8])
		if flags&0x8000 == 0 {
			return "", fmt.Errorf("dns reply not a response")
		}
		if flags&0x000F != 0 {
			return "", fmt.Errorf("dns rcode=%d", flags&0x000F)
		}
		return fmt.Sprintf("rcode=0 answers=%d", an), nil
	}
}

func buildQuery(name string) []byte {
	id := uint16(time.Now().UnixNano() & 0xFFFF)
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:], id)
	binary.BigEndian.PutUint16(q[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(q[4:], 0x0001) // 1 question
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01) // A, IN
	return q
}
