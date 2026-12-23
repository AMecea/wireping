package cluster

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"encoding/json"

	"wireping/internal/mesh"
	"wireping/internal/state"
)

// hub is a network whose links can be cut. A cut link swallows data without an
// error, like a real one.
type hub struct {
	mu    sync.Mutex
	ports map[netip.Addr]*port
	cut   map[string]bool // node name, or "a-b" for a link in name order
}

// port is one node's WireGuard.
type port struct {
	hub    *hub
	name   string
	mu     sync.Mutex
	keys   mesh.Keys
	cfg    mesh.Config
	accept chan net.Conn
}

func link(a, b string) string { return min(a, b) + "-" + max(a, b) }

// open reports whether packets flow: nobody cut the link, and both ends have
// the current key and address of the other.
func (h *hub) open(a, b *port) bool {
	h.mu.Lock()
	blocked := h.cut[a.name] || h.cut[b.name] || h.cut[link(a.name, b.name)]
	h.mu.Unlock()
	return !blocked && a.knows(b) && b.knows(a)
}

func (p *port) knows(o *port) bool {
	o.mu.Lock()
	key, ip := o.keys.Active, o.cfg.Address
	o.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.cfg.Peers, func(e mesh.Peer) bool { return e.Key == key && e.IP == ip })
}

func (h *hub) set(cut bool, what ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, w := range what {
		h.cut[w] = cut
	}
}

func newWGKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func (p *port) Keys() (mesh.Keys, error) { p.mu.Lock(); defer p.mu.Unlock(); return p.keys, nil }
func (p *port) DropKey() error           { p.mu.Lock(); defer p.mu.Unlock(); p.keys.Old = ""; return nil }
func (p *port) NewKey() (mesh.Keys, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys.Next == "" {
		p.keys.Next = newWGKey()
	}
	return p.keys, nil
}

func (p *port) Configure(c mesh.Config) error {
	p.mu.Lock()
	switch k := p.keys; c.Key {
	case k.Active:
	case k.Next:
		p.keys = mesh.Keys{Active: k.Next, Old: k.Active}
	case k.Old:
		p.keys = mesh.Keys{Active: k.Old, Next: k.Active}
	}
	if c.Key != p.keys.Active {
		p.mu.Unlock()
		return errors.New("unknown key")
	}
	p.cfg = c
	p.mu.Unlock()
	p.hub.mu.Lock()
	p.hub.ports[c.Address] = p
	p.hub.mu.Unlock()
	return nil
}

func (p *port) Status() (mesh.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return mesh.Status{Configured: p.cfg.Key != "", Keys: p.keys, Port: 51820}, nil
}

func (p *port) Accept(ctx context.Context) (net.Conn, netip.Addr, error) {
	select {
	case c := <-p.accept:
		a := c.(*hubConn)
		return a, a.from, nil
	case <-ctx.Done():
		return nil, netip.Addr{}, ctx.Err()
	}
}

type hubConn struct {
	net.Conn
	from netip.Addr
}

func (p *port) Dial(ctx context.Context, ip netip.Addr) (net.Conn, error) {
	for {
		p.hub.mu.Lock()
		to := p.hub.ports[ip]
		p.hub.mu.Unlock()
		if to != nil && p.hub.open(p, to) {
			a1, a2 := pair()
			b1, b2 := pair()
			go p.hub.carry(p, to, a2, b2)
			go p.hub.carry(p, to, b2, a2)
			p.mu.Lock()
			from := p.cfg.Address
			p.mu.Unlock()
			select {
			case to.accept <- &hubConn{b1, from}:
				return a1, nil
			case <-ctx.Done():
				a1.Close()
				b1.Close()
				return nil, ctx.Err()
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (h *hub) carry(a, b *port, from, to net.Conn) {
	defer to.Close()
	defer from.Close()
	buf := make([]byte, 32<<10)
	for {
		m, err := from.Read(buf)
		for wait := 0; !h.open(a, b); wait++ {
			if wait > 2000 {
				return // retransmission gives up
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err != nil {
			return
		}
		if _, err := to.Write(buf[:m]); err != nil {
			return
		}
	}
}

func pair() (a, b net.Conn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() { b, _ = l.Accept(); close(done) }()
	if a, err = net.Dial("tcp", l.Addr().String()); err != nil {
		panic(err)
	}
	<-done
	return a, b
}

// inbox stands in for Slack and PagerDuty.
type inbox struct {
	mu     sync.Mutex
	got    []delivery
	before func(from string) error // may stop a message before it arrives
	after  func(from string) error // may hide that it did
}

type delivery struct{ from, to, text, dedup string }

type outbox struct {
	*inbox
	from string
}

func (o outbox) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	var m struct {
		Text   string
		Action string `json:"event_action"`
		Dedup  string `json:"dedup_key"`
	}
	json.Unmarshal(raw, &m)
	if o.before != nil {
		if err := o.before(o.from); err != nil {
			return nil, err
		}
	}
	d := delivery{o.from, "slack", m.Text, ""}
	if r.URL.Host != "hooks.slack.com" {
		d = delivery{o.from, "pagerduty", m.Action, m.Dedup}
	}
	o.mu.Lock()
	o.got = append(o.got, d)
	o.mu.Unlock()
	if o.after != nil {
		if err := o.after(o.from); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

func (b *inbox) count(to, text string) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range b.got {
		if d.to == to && strings.Contains(d.text, text) {
			n++
		}
	}
	return n
}

type machine struct {
	name string
	dir  string
	port *port
	node *Node
	like string       // see Options
	stop func() error // waits for the end
}

type lab struct {
	*testing.T
	hub   *hub
	box   *inbox
	nodes map[string]*machine
}

var fast = Timing{Election: 500 * time.Millisecond, Lease: 400 * time.Millisecond, Commit: 20 * time.Millisecond, Judge: 50 * time.Millisecond,
	Heartbeat: 100 * time.Millisecond, Live: time.Second, Offline: 2 * time.Second, Replace: 3 * time.Second, Claim: 1500 * time.Millisecond, KeySwitch: 200 * time.Millisecond}

func (l *lab) options(m *machine) Options {
	o := Options{Dir: m.dir, Version: "test", Transport: outbox{l.box, m.name}, Timing: fast, like: m.like}
	if m.port != nil {
		o.Network = m.port
	}
	return o
}

func (l *lab) run(m *machine) {
	l.Helper()
	n, err := Open(l.options(m))
	if err != nil {
		l.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		err := n.Run(ctx)
		if err != nil && !errors.Is(err, ErrRestart) && !errors.Is(err, ErrRemoved) {
			slog.Error("a node ended", "node", m.name, "error", err)
		}
		done <- err
	}()
	var once sync.Once
	var result error
	m.node = n
	m.stop = func() error { once.Do(func() { cancel(); result = <-done }); return result }
}

func (l *lab) machine(name string) *machine {
	m := &machine{name: name, dir: l.TempDir(), port: &port{hub: l.hub, name: name, keys: mesh.Keys{Active: newWGKey()}, accept: make(chan net.Conn)}}
	l.nodes[name] = m
	return m
}

var lastPort atomic.Uint32

func init() { lastPort.Store(mathrand.Uint32N(20_000)) }

// freeAddress returns one to listen on later. Ports that systems hand out for
// port 0 and for connections are higher, so no other test takes it meanwhile.
func freeAddress() string {
	for {
		address := fmt.Sprintf("127.0.0.1:%d", 10_000+lastPort.Add(1)%20_000)
		if l, err := net.Listen("tcp", address); err == nil {
			l.Close()
			return address
		}
	}
}

// newLab starts a cluster. The first node is public, and so are those with a "+".
func newLab(t *testing.T, names ...string) *lab {
	t.Helper()
	l := &lab{T: t, hub: &hub{ports: map[netip.Addr]*port{}, cut: map[string]bool{}}, box: &inbox{}, nodes: map[string]*machine{}}
	first := l.machine(names[0])
	if err := Init(first.dir, names[0], NetworkWireGuard, Public{"127.0.0.1", freeAddress()}); err != nil {
		t.Fatal(err)
	}
	l.run(first)
	t.Cleanup(func() {
		l.hub.mu.Lock()
		clear(l.hub.cut)
		l.hub.mu.Unlock()
		var wg sync.WaitGroup
		for _, m := range l.nodes {
			if m.stop != nil {
				wg.Go(func() { m.stop() })
			}
		}
		wg.Wait()
	})
	for _, name := range names[1:] {
		l.join(name)
	}
	want := wantedVoters(len(names))
	l.eventually("the majority is complete", func() bool {
		voters := 0
		for _, h := range l.leader().node.health() {
			if h.Voter && h.Online {
				voters++
			}
		}
		return voters == want
	})
	return l
}

func (l *lab) join(name string) *machine {
	l.Helper()
	name, public := strings.CutSuffix(name, "+")
	m := l.machine(name)
	command, err := l.any().Token(l.soon())
	if err != nil {
		l.Fatal(err)
	}
	args := strings.Fields(command)
	var p Public
	if public {
		p.Host = "127.0.0.1"
	}
	if err := Join(l.soon(), m.dir, args[2], args[3], name, "test", m.port, p); err != nil {
		l.Fatal(err)
	}
	l.run(m)
	return m
}

func (l *lab) soon() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	l.Cleanup(cancel)
	return ctx
}

// any returns a node that is running and connected.
func (l *lab) any() *Node { return l.leader().node }

func (l *lab) leader() *machine {
	l.Helper()
	var found *machine
	l.eventually("there is a leader", func() bool {
		for name, m := range l.nodes {
			l.hub.mu.Lock()
			cut := l.hub.cut[name]
			l.hub.mu.Unlock()
			if m.node == nil || cut {
				continue
			}
			m.node.leader.mu.Lock()
			ready := m.node.leader.reports != nil && time.Since(m.node.leader.since) < time.Hour
			m.node.leader.mu.Unlock()
			if ready && m.node.raft.VerifyLeader().Error() == nil {
				found = m
				return true
			}
		}
		return false
	})
	return found
}

func (l *lab) eventually(what string, ok func() bool) {
	l.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	l.box.mu.Lock()
	defer l.box.mu.Unlock()
	l.Fatalf("did not happen: %s\nmessages: %+v", what, l.box.got)
}

func (l *lab) configYAML(url string) []byte {
	return []byte(`
platform:
  destinations: [{name: infra, type: slack, url: "https://hooks.slack.com/infra"}]
organizations:
  - id: acme
    limits: {min_interval: 100ms}
    allow_private: [127.0.0.0/8]
    destinations:
      - {name: ops, type: slack, url: "https://hooks.slack.com/ops"}
      - {name: oncall, type: pagerduty, routing_key: key}
    alerts: [ops, oncall]
    checks: [{name: Shop, url: "` + url + `", interval: 200ms, retries: 0}]
`)
}

// running lists the nodes that run checks for url.
func (l *lab) running(url string) (out []string) {
	for name, m := range l.nodes {
		if cfg := m.node.config(); cfg != nil && len(cfg.Organizations[0].Checks) > 0 && cfg.Organizations[0].Checks[0].URL == url {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (l *lab) openIncidents(n *Node) (count int) {
	n.fsm.view(func(s *state.State) {
		for _, i := range s.Incidents {
			if i.Open() {
				count++
			}
		}
	})
	return count
}
