package mesh

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// udpBind is a plain UDP socket for WireGuard. The library's own one reads 128
// large packets at a time, which costs tens of megabytes, and on Linux needs a
// routing socket that the restricted process may not open. The sockets stay open
// for the life of the process, because it gives up the right to make new ones.
type udpBind struct{ v4, v6 *net.UDPConn }

func newUDPBind(port int) (*udpBind, error) {
	v4, err4 := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
	if err4 == nil {
		port = v4.LocalAddr().(*net.UDPAddr).Port
	}
	v6, err6 := net.ListenUDP("udp6", &net.UDPAddr{Port: port})
	if err4 != nil && err6 != nil {
		return nil, errors.Join(err4, err6)
	}
	return &udpBind{v4, v6}, nil
}

func (b *udpBind) each(f func(*net.UDPConn)) {
	for _, c := range []*net.UDPConn{b.v4, b.v6} {
		if c != nil {
			f(c)
		}
	}
}

func (b *udpBind) port() (port uint16) {
	b.each(func(c *net.UDPConn) { port = uint16(c.LocalAddr().(*net.UDPAddr).Port) })
	return port
}

type endpoint netip.AddrPort

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e endpoint) DstToBytes() []byte  { b, _ := netip.AddrPort(e).MarshalBinary(); return b }
func (e endpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *udpBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	var fns []conn.ReceiveFunc
	b.each(func(c *net.UDPConn) {
		// What arrived before now is old. A handshake among it would collide
		// with the one about to start, and both sides would have to wait.
		c.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
		for old := make([]byte, 1); ; {
			if _, _, err := c.ReadFromUDPAddrPort(old); errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				break
			}
		}
		c.SetReadDeadline(time.Time{})
		fns = append(fns, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, from, err := c.ReadFromUDPAddrPort(packets[0])
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return 0, net.ErrClosed
			} else if err != nil {
				return 0, err
			}
			sizes[0], eps[0] = n, endpoint(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
			return 1, nil
		})
	})
	return fns, b.port(), nil
}

// Close only stops the receivers.
func (b *udpBind) Close() error {
	b.each(func(c *net.UDPConn) { c.SetReadDeadline(time.Unix(1, 0)) })
	return nil
}

func (b *udpBind) Send(bufs [][]byte, to conn.Endpoint) error {
	addr := netip.AddrPort(to.(endpoint))
	c := b.v4
	if addr.Addr().Is6() {
		c = b.v6
	}
	if c == nil {
		return net.ErrClosed
	}
	for _, p := range bufs {
		if _, err := c.WriteToUDPAddrPort(p, addr); err != nil {
			return err
		}
	}
	return nil
}

func (b *udpBind) SetMark(uint32) error { return nil }
func (b *udpBind) BatchSize() int       { return 1 }

func (b *udpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return endpoint(a), err
}
