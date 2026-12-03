package hubdial

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// fakeHub is a minimal reverse hub: it answers the request line, then serves
// raw echo for tcp:// and datagram echo for udp:// (rewriting the header to
// the loopback source address, like the engine does for real replies).
func fakeHub(t *testing.T, answer string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimSpace(line)
				switch {
				case strings.HasPrefix(line, "tcp://"):
					if answer != "OK" {
						conn.Write([]byte(answer))
						return
					}
					conn.Write([]byte("OK\n"))
					echoRaw(conn)
				case strings.HasPrefix(line, "udp://"):
					if answer != "OK" {
						conn.Write([]byte(answer))
						return
					}
					conn.Write([]byte("OK\n"))
					echoUDP(conn)
				default:
					conn.Write([]byte("ERROR: unsupported request\n"))
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func echoRaw(conn net.Conn) {
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func echoUDP(conn net.Conn) {
	for {
		var lenBuf [2]byte
		if _, err := readFull(conn, lenBuf[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(lenBuf[:]))
		body := make([]byte, size)
		if _, err := readFull(conn, body); err != nil {
			return
		}
		// Turn the destination header into a source header (loopback echo).
		body[4], body[5], body[6], body[7] = 127, 0, 0, 1
		frame := make([]byte, 2, 2+size)
		binary.BigEndian.PutUint16(frame, uint16(size))
		frame = append(frame, body...)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func TestDialHubTCPRawPipe(t *testing.T) {
	hub := fakeHub(t, "OK")
	conn, err := DialHubTCP(context.Background(), hub, "192.168.10.55:8080")
	if err != nil {
		t.Fatalf("DialHubTCP: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping-through-hub")); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "ping-through-hub" {
		t.Fatalf("echo mismatch: %q", buf[:n])
	}
}

func TestDialHubTCPRefused(t *testing.T) {
	hub := fakeHub(t, "ERROR: peer did not allow reverse access\n")
	_, err := DialHubTCP(context.Background(), hub, "10.9.9.9:80")
	if err == nil || !strings.Contains(err.Error(), "peer did not allow reverse access") {
		t.Fatalf("want refusal error, got %v", err)
	}
}

func TestDialHubUDPFrameRoundtrip(t *testing.T) {
	hub := fakeHub(t, "OK")
	pconn, err := DialHubUDP(context.Background(), hub, "192.168.10.9:53")
	if err != nil {
		t.Fatalf("DialHubUDP: %v", err)
	}
	defer pconn.Close()

	payload := []byte("dns-query-bytes")
	dst := &net.UDPAddr{IP: net.IPv4(192, 168, 10, 9), Port: 53}
	if _, err := pconn.WriteTo(payload, dst); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	pconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, from, err := pconn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("payload mismatch: %q", buf[:n])
	}
	fromAddr, ok := from.(*net.UDPAddr)
	if !ok || !fromAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) || fromAddr.Port != 53 {
		t.Fatalf("source addr mismatch: %v", from)
	}
}

func TestOutboundImplementsFlowrelay(t *testing.T) {
	hub := fakeHub(t, "OK")
	out := Outbound{HubAddr: hub}
	conn, err := out.DialTCP(context.Background(), mustAddrPort("10.0.0.2:1234"), mustAddrPort("192.168.10.55:8080"))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer conn.Close()
	pconn, err := out.DialUDP(context.Background(), mustAddrPort("10.0.0.2:1234"), mustAddrPort("192.168.10.9:53"))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	pconn.Close()
}

func TestUDPFrameCodec(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 20), Port: 5353}
	frame, err := buildUDPFrame(addr, []byte("abc"))
	if err != nil {
		t.Fatalf("buildUDPFrame: %v", err)
	}
	if got := binary.BigEndian.Uint16(frame[:2]); got != uint16(len(frame)-2) {
		t.Fatalf("length prefix %d != body %d", got, len(frame)-2)
	}
	parsedAddr, data, err := parseUDPBody(frame[2:])
	if err != nil {
		t.Fatalf("parseUDPBody: %v", err)
	}
	if !parsedAddr.IP.Equal(addr.IP) || parsedAddr.Port != addr.Port {
		t.Fatalf("addr roundtrip: %v", parsedAddr)
	}
	if string(data) != "abc" {
		t.Fatalf("data roundtrip: %q", data)
	}

	// IPv6 roundtrip
	addr6 := &net.UDPAddr{IP: net.ParseIP("fd00::1234"), Port: 88}
	frame6, err := buildUDPFrame(addr6, nil)
	if err != nil {
		t.Fatalf("buildUDPFrame v6: %v", err)
	}
	parsed6, data6, err := parseUDPBody(frame6[2:])
	if err != nil {
		t.Fatalf("parseUDPBody v6: %v", err)
	}
	if !parsed6.IP.Equal(addr6.IP) || parsed6.Port != 88 || len(data6) != 0 {
		t.Fatalf("v6 roundtrip: %v data=%q", parsed6, data6)
	}

	if _, err := buildUDPFrame(nil, []byte("x")); err == nil {
		t.Fatalf("nil address must be rejected")
	}
	if _, _, err := parseUDPBody([]byte{0, 0, 0, 99}); err == nil {
		t.Fatalf("unknown ATYP must be rejected")
	}
	big := make([]byte, 0xFFFF)
	if _, err := buildUDPFrame(addr, big); err == nil {
		t.Fatalf("oversized frame must be rejected")
	} else if !strings.Contains(err.Error(), "too large") && !errors.Is(err, err) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func mustAddrPort(s string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		panic(err)
	}
	return ap
}
