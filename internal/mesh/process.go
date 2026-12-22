// Package mesh runs WireGuard inside a separate, restricted process.
//
// The process creates and keeps the WireGuard key. It has no host network
// interface: the tunnel exists only in its memory, with one open port. The main
// process connects to it over a unix socket to open and accept streams, which
// carry mutual TLS. The network process never connects to the main process.
package mesh

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	// Port is the only port inside the tunnel.
	Port = 7443
	// DefaultUDPPort is where WireGuard listens.
	DefaultUDPPort = 51820

	mtu        = 1280 // fits through other tunnels and mobile networks
	maxWaiting = 32
	maxRequest = 1 << 20
)

// Keys are the public parts of the node's keys. Next is a replacement that is
// not in use yet, Old is what the active key has replaced.
type Keys struct{ Active, Next, Old string }

const (
	active = iota
	next
	old
)

type Config struct {
	Address netip.Addr
	Key     string // which of the node's keys to use
	Peers   []Peer
}

type Peer struct {
	Key      string
	IP       netip.Addr
	Endpoint string // ip:port, empty if unknown
	Try      int    // when it changes, Endpoint is used again even if it is the same
}

type Status struct {
	Configured bool
	Keys       Keys
	Port       int
	Peers      map[netip.Addr]PeerStatus
}

type PeerStatus struct {
	Endpoint  string // where its packets last came from
	Handshake time.Time
}

type request struct {
	Op     string     // keys, newkey, dropkey, configure, status, dial, accept
	Config *Config    `json:",omitempty"`
	IP     netip.Addr `json:",omitzero"`
}

type reply struct {
	Error  string     `json:",omitempty"`
	Keys   *Keys      `json:",omitempty"`
	Status *Status    `json:",omitempty"`
	From   netip.Addr `json:",omitzero"`
}

type process struct {
	path string
	bind *udpBind

	mu      sync.Mutex
	private [3]string // hex: active, next, old
	dev     *device.Device
	net     *netstack.Net
	cfg     Config
	inbound chan net.Conn
	done    chan struct{}
}

// Run serves the unix socket until ctx ends. Once its sockets are open, it calls
// restrict to give up everything it will not need again.
func Run(ctx context.Context, dir, socket string, port int, restrict func() error) error {
	if os.Geteuid() == 0 {
		return errors.New("the network process must not run as root")
	}
	bind, err := newUDPBind(port)
	if err != nil {
		return err
	}
	defer bind.each(func(c *net.UDPConn) { c.Close() })
	p := &process{path: filepath.Join(dir, "wireguard.json"), bind: bind, inbound: make(chan net.Conn, maxWaiting), done: make(chan struct{})}
	if err := p.loadKeys(); err != nil {
		return err
	}
	os.Remove(socket) // left over from a crash
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	// The directory decides who else may enter; the group is the main process's.
	if err := os.Chmod(socket, 0o660); err != nil {
		return err
	}
	if err := restrict(); err != nil {
		return fmt.Errorf("cannot restrict this process: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	defer p.close()
	slog.Info("network process started", "udp_port", port)
	for {
		c, err := l.Accept()
		if ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		go p.serve(c.(*net.UnixConn))
	}
}

func (p *process) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	close(p.done)
	if p.dev != nil {
		p.dev.Close()
	}
}

func (p *process) loadKeys() error {
	b, err := os.ReadFile(p.path)
	if errors.Is(err, os.ErrNotExist) {
		if p.private[active], err = newKey(); err != nil {
			return err
		}
		return p.saveKeys()
	} else if err != nil {
		return err
	}
	return json.Unmarshal(b, &p.private)
}

func (p *process) saveKeys() error {
	b, _ := json.Marshal(p.private)
	tmp := p.path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.path)
}

func newKey() (string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k.Bytes()), nil
}

func public(private string) string {
	b, _ := hex.DecodeString(private)
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(k.PublicKey().Bytes())
}

func (p *process) keys() *Keys {
	return &Keys{public(p.private[active]), public(p.private[next]), public(p.private[old])}
}

func (p *process) serve(c *net.UnixConn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req request
	line, err := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &req) != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	switch req.Op {
	case "keys":
		p.mu.Lock()
		defer p.mu.Unlock()
		send(c, reply{Keys: p.keys()})
	case "newkey":
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.private[next] == "" { // never replace one that others may already expect
			if p.private[next], err = newKey(); err == nil {
				err = p.saveKeys()
			}
		}
		send(c, reply{Keys: p.keys(), Error: text(err)})
	case "dropkey":
		p.mu.Lock()
		defer p.mu.Unlock()
		p.private[old] = ""
		send(c, reply{Error: text(p.saveKeys())})
	case "configure":
		if req.Config == nil {
			return
		}
		send(c, reply{Error: text(p.configure(*req.Config))})
	case "status":
		s, err := p.status()
		send(c, reply{Status: s, Error: text(err)})
	case "dial":
		p.dial(c, req.IP)
	case "accept":
		var in net.Conn
		select {
		case in = <-p.inbound:
		case <-p.done:
			return
		}
		if send(c, reply{From: remoteIP(in)}) != nil { // the main process went away meanwhile
			p.offer(in)
			return
		}
		pipe(c, in)
	}
}

func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func send(c net.Conn, r reply) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = c.Write(append(b, '\n'))
	return err
}

func remoteIP(c net.Conn) netip.Addr {
	a, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	return a.Addr().Unmap()
}

// configure brings WireGuard in line with cfg. Unchanged peers keep running.
func (p *process) configure(cfg Config) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch k := &p.private; {
	case cfg.Key == "" || cfg.Key == public(k[active]):
	case cfg.Key == public(k[next]):
		k[active], k[next], k[old] = k[next], "", k[active]
	case cfg.Key == public(k[old]): // the change did not go through after all
		k[active], k[next], k[old] = k[old], k[active], ""
	}
	if err := p.saveKeys(); err != nil {
		return err
	}
	if cfg.Key != public(p.private[active]) {
		return errors.New("this node's WireGuard key is missing, remove the node and join again")
	}
	if p.dev == nil {
		if err := p.start(cfg.Address); err != nil {
			return err
		}
	} else if cfg.Address != p.cfg.Address {
		return errors.New("the tunnel address cannot change while running")
	}

	var s strings.Builder
	if p.cfg.Key != cfg.Key {
		fmt.Fprintf(&s, "private_key=%s\n", p.private[active])
	}
	gone := map[string]Peer{}
	for _, o := range p.cfg.Peers {
		gone[o.Key] = o
	}
	for _, n := range cfg.Peers {
		if _, err := hex.DecodeString(n.Key); err != nil || len(n.Key) != 64 || !n.IP.Is4() {
			return fmt.Errorf("invalid peer %s", n.IP)
		}
		o, known := gone[n.Key]
		delete(gone, n.Key)
		if known && o == n {
			continue
		}
		fmt.Fprintf(&s, "public_key=%s\n", n.Key)
		if !known || o.IP != n.IP {
			// A peer may only use its own address.
			fmt.Fprintf(&s, "replace_allowed_ips=true\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n", n.IP)
		}
		if n.Endpoint != "" && (n.Endpoint != o.Endpoint || n.Try != o.Try) { // otherwise keep the address WireGuard found itself
			fmt.Fprintf(&s, "endpoint=%s\n", n.Endpoint)
		}
	}
	var remove strings.Builder
	for key := range gone {
		fmt.Fprintf(&remove, "public_key=%s\nremove=true\n", key)
	}
	// Remove first: a new key takes over the address of the old one.
	for _, part := range []string{remove.String(), s.String()} {
		if part != "" {
			if err := p.dev.IpcSet(part); err != nil {
				return errors.New("WireGuard refused the configuration") // its error could contain the key
			}
		}
	}
	p.cfg = cfg
	return nil
}

func (p *process) start(address netip.Addr) error {
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{address}, nil, mtu)
	if err != nil {
		return err
	}
	// Silent: strangers could otherwise fill the log.
	dev := device.NewDevice(tun, p.bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\n", p.private[active])); err != nil {
		dev.Close()
		return errors.New("WireGuard refused the key")
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return err
	}
	l, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(address, Port))
	if err != nil {
		dev.Close()
		return err
	}
	p.dev, p.net = dev, stack
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.offer(c)
		}
	}()
	return nil
}

func (p *process) offer(c net.Conn) {
	select {
	case p.inbound <- c:
	default:
		c.Close() // the main process is not keeping up or not running
	}
}

func (p *process) status() (*Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &Status{Keys: *p.keys(), Peers: map[netip.Addr]PeerStatus{}}
	if p.dev == nil {
		return s, nil
	}
	s.Configured = true
	raw, err := p.dev.IpcGet()
	if err != nil {
		return nil, errors.New("cannot read WireGuard status")
	}
	byKey := map[string]netip.Addr{}
	for _, peer := range p.cfg.Peers {
		byKey[peer.Key] = peer.IP
	}
	var ip netip.Addr
	for line := range strings.Lines(raw) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		ps := s.Peers[ip]
		switch k {
		case "listen_port":
			s.Port, _ = strconv.Atoi(v)
			continue
		case "public_key":
			ip = byKey[v]
			continue
		case "endpoint":
			ps.Endpoint = v
		case "last_handshake_time_sec":
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				ps.Handshake = time.Unix(n, 0)
			}
		default:
			continue
		}
		if ip.IsValid() {
			s.Peers[ip] = ps
		}
	}
	return s, nil
}

// dial connects to the one port of another member.
func (p *process) dial(c *net.UnixConn, ip netip.Addr) {
	p.mu.Lock()
	stack, member := p.net, false
	for _, peer := range p.cfg.Peers {
		member = member || peer.IP == ip
	}
	p.mu.Unlock()
	if stack == nil || !member {
		send(c, reply{Error: fmt.Sprintf("%s is not a member", ip)})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, Port))
	if err != nil {
		send(c, reply{Error: fmt.Sprintf("no direct connection to %s", ip)})
		return
	}
	if send(c, reply{}) != nil {
		out.Close()
		return
	}
	pipe(c, out)
}

type halfCloser interface{ CloseWrite() error }

// pipe copies in both directions until both ends are done.
func pipe(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	var wg sync.WaitGroup
	for _, d := range [][2]net.Conn{{a, b}, {b, a}} {
		wg.Go(func() {
			_, err := io.Copy(d[0], d[1])
			if h, ok := d[0].(halfCloser); ok && err == nil {
				h.CloseWrite()
				return
			}
			a.Close()
			b.Close()
		})
	}
	wg.Wait()
}
