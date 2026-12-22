package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// LocalError means that this machine does not let the program ping.
type LocalError struct {
	Err  error
	Help string
}

func (e *LocalError) Error() string {
	return "this machine cannot ping (" + e.Err.Error() + ")" + e.Help
}

var openPing = icmp.ListenPacket // tests replace it

// ping sends one echo request and waits for the answer. The retries of the
// check make up for a lost packet.
func (p *Prober) ping(ctx context.Context, r *Result) error {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", p.check.Address)
	r.Timing.DNS = time.Since(r.At)
	if err != nil {
		return err
	}
	// The kernel may change the ID, so random data tells which answer is ours.
	data := make([]byte, 32)
	rand.Read(data)
	var first error
	for _, ip := range ips { // the first one that a packet can be sent to, like the dialer does
		ip = ip.Unmap()
		start := time.Now()
		conn, err := p.sendPing(ip, data)
		if err == nil {
			defer conn.Close()
			defer endWith(ctx, conn)()
			err = awaitPing(conn, ip, data)
			r.Timing.Wait = time.Since(start)
			return err
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// sendPing uses the kind of socket that needs no privileges.
func (p *Prober) sendPing(ip netip.Addr, data []byte) (*icmp.PacketConn, error) {
	if err := guard(ip, p.allow); err != nil {
		return nil, err
	}
	network, local, request := "udp4", "0.0.0.0", icmp.Type(ipv4.ICMPTypeEcho)
	if ip.Is6() {
		network, local, request = "udp6", "::", ipv6.ICMPTypeEchoRequest
	}
	m := icmp.Message{Type: request, Body: &icmp.Echo{ID: int(data[0])<<8 | int(data[1]), Seq: 1, Data: data}}
	b, err := m.Marshal(nil)
	if err != nil {
		return nil, err
	}
	conn, err := openPing(network, local)
	if err != nil {
		local := &LocalError{Err: err}
		if runtime.GOOS == "linux" && errors.Is(err, os.ErrPermission) {
			local.Help = `: set its sysctl net.ipv4.ping_group_range to "0 2147483647"`
		}
		return nil, local
	}
	if _, err = conn.WriteTo(b, &net.UDPAddr{IP: ip.AsSlice()}); err != nil {
		conn.Close()
		var op *net.OpError
		if errors.As(err, &op) {
			err = op.Err // without the addresses of the socket, which look like UDP
		}
		if errors.Is(err, os.ErrPermission) { // for example a local firewall
			err = &LocalError{Err: err}
		}
		return nil, err
	}
	return conn, nil
}

func awaitPing(conn *icmp.PacketConn, ip netip.Addr, data []byte) error {
	protocol, reply := ipv4.ICMPTypeEchoReply.Protocol(), icmp.Type(ipv4.ICMPTypeEchoReply)
	if ip.Is6() {
		protocol, reply = ipv6.ICMPTypeEchoReply.Protocol(), ipv6.ICMPTypeEchoReply
	}
	buf := make([]byte, 1500)
	for { // macOS also delivers the answers to other programs
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		m, err := icmp.ParseMessage(protocol, buf[:n])
		if err != nil || m.Type != reply {
			continue
		}
		if echo, ok := m.Body.(*icmp.Echo); ok && bytes.Equal(echo.Data, data) {
			return nil
		}
	}
}
