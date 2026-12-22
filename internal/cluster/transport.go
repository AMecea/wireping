package cluster

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/hashicorp/raft"

	"wireping/internal/mesh"
	"wireping/internal/pki"
	"wireping/internal/state"
)

// Network is the private network between the nodes, normally a mesh.Client.
type Network interface {
	Keys() (mesh.Keys, error)
	NewKey() (mesh.Keys, error)
	DropKey() error
	Configure(mesh.Config) error
	Status() (mesh.Status, error)
	Dial(ctx context.Context, ip netip.Addr) (net.Conn, error)
	Accept(ctx context.Context) (net.Conn, netip.Addr, error)
}

// Kinds of connection, chosen during the TLS handshake. All of them need the
// certificates of two current members.
const (
	protoRaft    = "raft"
	protoAPI     = "api"
	protoRelay   = "relay"   // asks a public node to pass a connection on
	protoRelayed = "relayed" // carries a connection that was passed on
)

const (
	directTimeout    = 3 * time.Second
	handshakeTimeout = 10 * time.Second
	maxHandshakes    = 64
	maxRelayed       = 128
)

// peerConn is an encrypted connection to another member.
type peerConn struct {
	*tls.Conn
	node    *Node
	peer    string
	proto   string
	relayed bool
}

func (c *peerConn) Close() error {
	c.node.mu.Lock()
	delete(c.node.conns, c)
	c.node.mu.Unlock()
	return c.Conn.Close()
}

func (n *Node) track(c *tls.Conn, peer string, relayed bool) (*peerConn, error) {
	p := &peerConn{c, n, peer, c.ConnectionState().NegotiatedProtocol, relayed}
	n.mu.Lock()
	n.conns[p] = true
	n.mu.Unlock()
	if _, ok := n.members()[peer]; !ok { // removed while connecting
		p.Close()
		return nil, errRemoved
	}
	return p, nil
}

var errRemoved = errors.New("the node was removed")

// closeConns closes the connections that match.
func (n *Node) closeConns(match func(*peerConn) bool) {
	n.mu.Lock()
	var list []*peerConn
	for c := range n.conns {
		if match(c) {
			list = append(list, c)
		}
	}
	n.mu.Unlock()
	for _, c := range list {
		go c.Close() // says goodbye first, which can take seconds
	}
}

// verify accepts only current members, each with its own certificate and, on
// direct connections, its own address. want is empty for incoming connections.
func (n *Node) verify(want string, from netip.Addr) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		id, pin, err := pki.PeerPin(cs, n.ca)
		if err != nil {
			return err
		}
		m, ok := n.members()[id]
		switch {
		case !ok || m.Pin != pin:
			return fmt.Errorf("%s is not a member", id)
		case want != "" && id != want:
			return fmt.Errorf("%s answered instead of %s", id, want)
		case from.IsValid() && m.IP != from:
			return fmt.Errorf("%s used the address of another node", id)
		}
		return nil
	}
}

func (n *Node) tlsConfig(want string, from netip.Addr, protos ...string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{n.cert}, NextProtos: protos,
		ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
		InsecureSkipVerify: true, // host names mean nothing here, VerifyConnection checks the member instead
		VerifyConnection:   n.verify(want, from),
	}
}

// path remembers how a peer can be reached.
type path struct {
	directOK   time.Time // last success
	directFail time.Time // last failure, zero after a success
	endpoint   string    // given to WireGuard
	next       int       // candidate to try
}

func (n *Node) path(id string, f func(*path)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.paths[id]
	if p == nil {
		p = &path{}
		n.paths[id] = p
	}
	f(p)
}

// dial connects to a member, through another one if there is no direct way.
func (n *Node) dial(ctx context.Context, id, proto string) (net.Conn, error) {
	all := n.members()
	to, ok := all[id]
	if !ok {
		return nil, errRemoved
	}
	var relays []state.Node
	for _, m := range all {
		if m.Public() && m.ID != id && m.ID != n.id.ID {
			relays = append(relays, m)
		}
	}
	skip := false
	n.path(id, func(p *path) { skip = len(relays) > 0 && time.Since(p.directFail) < 2*directTimeout })
	err := errors.New("no direct connection")
	if !skip {
		var c net.Conn
		if c, err = n.dialDirect(ctx, to, proto); err == nil {
			return c, nil
		}
	}
	for _, r := range relays {
		c, relayErr := n.dialRelay(ctx, r, to, proto)
		if relayErr == nil {
			return c, nil
		}
		err = fmt.Errorf("%w; through %s: %w", err, r.Name, relayErr)
	}
	return nil, fmt.Errorf("cannot reach node %s: %w", to.Name, err)
}

func (n *Node) dialDirect(ctx context.Context, to state.Node, proto string) (net.Conn, error) {
	if n.opt.Network == nil {
		return nil, errors.New("this node has no network")
	}
	ctx, cancel := context.WithTimeout(ctx, directTimeout)
	defer cancel()
	raw, err := n.opt.Network.Dial(ctx, to.IP)
	var c net.Conn
	if err == nil {
		c, err = n.client(ctx, raw, to.ID, proto, false)
	}
	n.path(to.ID, func(p *path) {
		if err != nil {
			p.directFail = time.Now()
		} else {
			p.directFail = time.Time{}
		}
	})
	return c, err
}

func (n *Node) client(ctx context.Context, raw net.Conn, id, proto string, relayed bool) (net.Conn, error) {
	c := tls.Client(raw, n.tlsConfig(id, netip.Addr{}, proto))
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return n.track(c, id, relayed)
}

func (n *Node) dialRelay(ctx context.Context, relay, to state.Node, proto string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*directTimeout)
	defer cancel()
	outer, err := n.dialDirect(ctx, relay, protoRelay)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { outer.Close() })
	defer stop()
	fmt.Fprintln(outer, to.ID)
	ok := make([]byte, 3)
	if _, err := io.ReadFull(outer, ok); err != nil || string(ok) != "ok\n" {
		outer.Close()
		return nil, fmt.Errorf("%s cannot reach it either", relay.Name)
	}
	return n.client(ctx, outer, to.ID, proto, true)
}

// accept takes connections from the private network until ctx ends.
func (n *Node) accept(ctx context.Context) {
	for ctx.Err() == nil {
		c, from, err := n.opt.Network.Accept(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second): // the network process restarts
			}
			continue
		}
		go n.serveConn(ctx, c, from)
	}
}

// serveConn identifies the caller and hands the connection to the right part.
// from is not valid if another node passed the connection on.
func (n *Node) serveConn(ctx context.Context, raw net.Conn, from netip.Addr) {
	select {
	case n.handshakes <- struct{}{}:
	default:
		raw.Close()
		return
	}
	protos := []string{protoRaft, protoAPI}
	if from.IsValid() {
		protos = append(protos, protoRelay, protoRelayed)
	}
	c := tls.Server(raw, n.tlsConfig("", from, protos...))
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := c.HandshakeContext(hctx)
	cancel()
	<-n.handshakes
	if err != nil {
		raw.Close()
		if !errors.Is(err, io.EOF) && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			n.suspicious("refused", fmt.Sprintf("connection from %s: %v", from, err))
		}
		return
	}
	peer := c.ConnectionState().PeerCertificates[0].Subject.CommonName
	p, err := n.track(c, peer, !from.IsValid())
	if err != nil {
		return
	}
	to := n.apiConns
	switch c.ConnectionState().NegotiatedProtocol {
	case protoRaft:
		to = n.raftConns
	case protoAPI:
	case protoRelay:
		n.serveRelay(ctx, p)
		return
	case protoRelayed:
		if m := n.members()[peer]; !m.Public() {
			p.Close()
			return
		}
		n.serveConn(ctx, p, netip.Addr{})
		return
	default:
		p.Close()
		return
	}
	select {
	case to <- p:
	case <-ctx.Done():
		p.Close()
	case <-time.After(handshakeTimeout):
		p.Close()
	}
}

// serveRelay passes a connection on to a third member. The two ends encrypt it
// between themselves, so this node cannot read or change it.
func (n *Node) serveRelay(ctx context.Context, in *peerConn) {
	defer in.Close()
	select {
	case n.relays <- struct{}{}:
		defer func() { <-n.relays }()
	default:
		return
	}
	in.SetReadDeadline(time.Now().Add(handshakeTimeout))
	r := bufio.NewReaderSize(in, 64)
	line, err := r.ReadSlice('\n')
	to, ok := n.members()[strings.TrimSpace(string(line))]
	if err != nil || !ok || !n.members()[n.id.ID].Public() {
		return
	}
	in.SetReadDeadline(time.Time{})
	out, err := n.dialDirect(ctx, to, protoRelayed)
	if err != nil {
		return
	}
	defer out.Close()
	if _, err := io.WriteString(in, "ok\n"); err != nil {
		return
	}
	go func() {
		defer in.Close()
		defer out.Close()
		io.Copy(out, r)
	}()
	io.Copy(in, out)
}

type nodeAddr string

func (nodeAddr) Network() string  { return "node" }
func (a nodeAddr) String() string { return string(a) }

// listener hands accepted connections to raft or the HTTP server.
type listener struct {
	conns chan net.Conn
	done  <-chan struct{}
	addr  nodeAddr
}

func (l listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l listener) Close() error   { return nil }
func (l listener) Addr() net.Addr { return l.addr }

type raftStream struct {
	listener
	n *Node
}

func (s raftStream) Dial(to raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), max(timeout, 3*directTimeout))
	defer cancel()
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return s.n.dial(ctx, string(to), protoRaft)
}

func (n *Node) httpClient(dial func(ctx context.Context, id string) (net.Conn, error)) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			id, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dial(ctx, id)
		},
		MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute,
	}}
}

// suspicious counts events that a healthy cluster does not have. Several within
// a short time raise a platform alert.
func (n *Node) suspicious(kind, detail string) {
	slog.Warn(suspicion[kind], "detail", detail)
	n.mu.Lock()
	e := n.suspicions[kind]
	if time.Since(e.start) > 10*time.Minute {
		e.start, e.count = time.Now(), 0
	}
	e.count++
	n.suspicions[kind] = e
	n.mu.Unlock()
	if e.count == 5 {
		go n.warn(warning{kind, detail})
	}
}

type suspects struct {
	start time.Time
	count int
}

var suspicion = map[string]string{
	"refused": "Connections without a valid node certificate",
	"join":    "Repeated failed attempts to join the cluster",
}
