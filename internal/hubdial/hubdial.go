// Package hubdial speaks the gonc linkagent reverse-hub request-line protocol
// (see apps/linkhub.go in the engine) and adapts it to a flowrelay.Outbound,
// so a flowrelay TUN instance — the VPN server's reverse-access tunnel — can
// route flows into consenting client networks through the in-tunnel mux.
//
// Wire protocol on the hub stream:
//
//	"tcp://host:port\n"  → "OK\n" → raw bidirectional pipe to the target
//	"udp://host:port\n"  → "OK\n" → length-prefixed SOCKS5 UDP frames
//	any failure          → "ERROR: ...\n" (the conn is then unusable)
//
// UDP frames are [2-byte big-endian length][SOCKS5 UDP header][data] where
// the header is RSV(2 zero bytes) FRAG(1 zero byte) ATYP(1) ADDR PORT(2).
// Outbound frames carry the destination address; frames coming back carry the
// source address, which ReadFrom reports. The executor that actually opens
// the UDP socket lives on the client side (handleRemoteUDPAssociate).
package hubdial

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// RequestTimeout bounds the request-line handshake (dial + request + ack).
// The hub itself allows 30 seconds before abandoning a request.
const RequestTimeout = 30 * time.Second

const (
	atypIPv4 = 1
	atypIPv6 = 4
)

// DialHubTCP dials the reverse hub, sends "tcp://target", and returns the raw
// pipe once the hub acknowledges with OK. The caller owns the conn.
func DialHubTCP(ctx context.Context, hubAddr, target string) (net.Conn, error) {
	return dialHub(ctx, hubAddr, "tcp://"+target)
}

// DialHubUDP dials the reverse hub, sends "udp://target", and returns the
// association as a packet conn framed over the hub stream. The caller owns it.
func DialHubUDP(ctx context.Context, hubAddr, target string) (net.PacketConn, error) {
	conn, err := dialHub(ctx, hubAddr, "udp://"+target)
	if err != nil {
		return nil, err
	}
	return &hubPacketConn{conn: conn}, nil
}

// Outbound routes flowrelay flows through a reverse hub. It implements
// flowrelay.Outbound. HubAddr is the loopback endpoint the engine logs as
// "[linkagent] Reverse hub listening on ...".
type Outbound struct {
	HubAddr string
}

// DialTCP implements flowrelay.Outbound.
func (o Outbound) DialTCP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	return DialHubTCP(ctx, o.HubAddr, dst.String())
}

// DialUDP implements flowrelay.Outbound.
func (o Outbound) DialUDP(ctx context.Context, src, dst netip.AddrPort) (net.PacketConn, error) {
	return DialHubUDP(ctx, o.HubAddr, dst.String())
}

func dialHub(ctx context.Context, hubAddr, request string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", hubAddr)
	if err != nil {
		return nil, fmt.Errorf("hubdial: dial hub %s: %w", hubAddr, err)
	}
	if err := runHubRequest(ctx, conn, request); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// runHubRequest writes the request line, reads the ack line, and clears the
// deadline on success so the conn becomes an unrestricted pipe. Ack reads are
// one byte at a time: bufio would swallow bytes that belong to the data pipe.
func runHubRequest(ctx context.Context, conn net.Conn, request string) error {
	deadline := time.Now().Add(RequestTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, request+"\n"); err != nil {
		return fmt.Errorf("hubdial: send %q: %w", request, err)
	}
	line, err := readRequestAck(conn)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("hubdial: read ack for %q: %w", request, err)
	}
	if line != "OK" {
		return fmt.Errorf("hubdial: hub refused %q: %s", request, line)
	}
	return nil
}

func readRequestAck(conn net.Conn) (string, error) {
	var buf [1]byte
	var line []byte
	for len(line) < 512 {
		n, err := conn.Read(buf[:])
		if err != nil {
			return "", err
		}
		if n > 0 {
			if buf[0] == '\n' {
				return strings.TrimRight(string(line), "\r"), nil
			}
			line = append(line, buf[0])
		}
	}
	return "", errors.New("hubdial: request line too long")
}

// buildUDPFrame encodes one length-prefixed SOCKS5 UDP datagram for addr.
func buildUDPFrame(addr *net.UDPAddr, data []byte) ([]byte, error) {
	if addr == nil || addr.IP == nil || addr.IP.To16() == nil {
		return nil, errors.New("hubdial: invalid UDP address")
	}
	var header []byte
	if ip4 := addr.IP.To4(); ip4 != nil {
		header = []byte{0, 0, 0, atypIPv4} // RSV(2) FRAG(1) ATYP(1)
		header = append(header, ip4...)
	} else if ip6 := addr.IP.To16(); ip6 != nil {
		header = []byte{0, 0, 0, atypIPv6}
		header = append(header, ip6...)
	} else {
		return nil, fmt.Errorf("hubdial: unsupported UDP address %s", addr.IP)
	}
	port := addr.Port
	header = append(header, byte(port>>8), byte(port&0xFF))
	total := len(header) + len(data)
	if total > 0xFFFF {
		return nil, fmt.Errorf("hubdial: UDP frame too large (%d bytes)", total)
	}
	frame := make([]byte, 0, 2+total)
	frame = binary.BigEndian.AppendUint16(frame, uint16(total))
	frame = append(frame, header...)
	frame = append(frame, data...)
	return frame, nil
}

// parseUDPBody splits one frame body (the length prefix already consumed)
// into its source address and payload.
func parseUDPBody(body []byte) (*net.UDPAddr, []byte, error) {
	if len(body) < 4 {
		return nil, nil, errors.New("hubdial: truncated UDP frame header")
	}
	atyp := body[3]
	var addr *net.UDPAddr
	var data []byte
	switch atyp {
	case atypIPv4:
		if len(body) < 10 {
			return nil, nil, errors.New("hubdial: truncated IPv4 UDP frame")
		}
		addr = &net.UDPAddr{
			IP:   append([]byte(nil), body[4:8]...),
			Port: int(body[8])<<8 | int(body[9]),
		}
		data = body[10:]
	case atypIPv6:
		if len(body) < 22 {
			return nil, nil, errors.New("hubdial: truncated IPv6 UDP frame")
		}
		addr = &net.UDPAddr{
			IP:   append([]byte(nil), body[4:20]...),
			Port: int(body[20])<<8 | int(body[21]),
		}
		data = body[22:]
	default:
		return nil, nil, fmt.Errorf("hubdial: unsupported UDP address type %d", atyp)
	}
	return addr, data, nil
}

// hubPacketConn is a net.PacketConn over one reverse-hub association. Writes
// append the destination header; reads strip the source header. flowrelay
// drives it with plain WriteTo/ReadFrom plus deadline refreshes.
type hubPacketConn struct {
	conn    net.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (p *hubPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	var lenBuf [2]byte
	if _, err := io.ReadFull(p.conn, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(lenBuf[:]))
	if size == 0 {
		return 0, nil, errors.New("hubdial: zero-length UDP frame")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(p.conn, body); err != nil {
		return 0, nil, err
	}
	addr, data, err := parseUDPBody(body)
	if err != nil {
		return 0, nil, err
	}
	n := copy(b, data) // truncate like a UDP socket when the buffer is short
	return n, addr, nil
}

func (p *hubPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("hubdial: WriteTo requires *net.UDPAddr, got %T", addr)
	}
	frame, err := buildUDPFrame(udpAddr, b)
	if err != nil {
		return 0, err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *hubPacketConn) Close() error                       { return p.conn.Close() }
func (p *hubPacketConn) LocalAddr() net.Addr                { return p.conn.LocalAddr() }
func (p *hubPacketConn) SetDeadline(t time.Time) error      { return p.conn.SetDeadline(t) }
func (p *hubPacketConn) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *hubPacketConn) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }
