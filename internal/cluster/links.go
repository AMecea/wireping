package cluster

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"wireping/internal/mesh"
	"wireping/internal/state"
)

const (
	keyLifetime = 90 * 24 * time.Hour
	infoTime    = 12 // heartbeats after which gossip is too old
)

// info is what a node knows about ways to reach others.
type info struct {
	Seen  map[string]string // node ID to the address its packets come from
	Local []string          // its own addresses in local networks
	Age   time.Duration
	at    time.Time
}

// gossip carries a node's own info and what it recently heard from others, so
// that two nodes that cannot talk yet learn about each other.
type gossip struct{ Infos map[string]info }

type linkState struct {
	configured mesh.Config
	useKey     string // overrides the key from the member list while cut off
	recorded   string // this node's key in the member list
	connected  time.Time
	flipped    time.Time
	rotated    time.Time
	problem    string
}

// keepLinks keeps WireGuard configured and connections as direct as possible.
func (n *Node) keepLinks(ctx context.Context) {
	tick := time.NewTicker(n.opt.Timing.Heartbeat)
	defer tick.Stop()
	n.links.connected, n.links.rotated = time.Now(), time.Now()
	for {
		if err := n.link(ctx); err != nil && ctx.Err() == nil {
			if n.links.problem != err.Error() {
				slog.Error("private network problem", "error", err)
			}
			n.links.problem = err.Error()
		} else {
			n.links.problem = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-n.linksCh:
		}
	}
}

func (n *Node) link(ctx context.Context) error {
	st, err := n.opt.Network.Status()
	if err != nil {
		return err
	}
	all := n.members()
	self, ok := all[n.id.ID]
	if !ok {
		return nil // the first node, still being set up
	}
	if self.Key == "" { // a single node that became a cluster
		self.Key = st.Keys.Active
		_, err := n.Do(ctx, &state.Command{Op: state.OpNode, Node: &self})
		return err
	}
	l := &n.links
	now := time.Now()

	if self.Key != l.recorded {
		l.recorded, l.useKey = self.Key, ""
	}
	key := self.Key
	if l.useKey != "" {
		key = l.useKey
	}
	// Cut off with two keys: perhaps the others have already switched to the
	// new one, or not yet, and this node could not hear about it.
	other := st.Keys.Next
	if other == "" {
		other = st.Keys.Old
	}
	if patience := 6 * n.opt.Timing.Heartbeat; len(all) > 1 && other != "" && now.Sub(l.connected) > patience && now.Sub(l.flipped) > patience {
		l.useKey, l.flipped = other, now
		key = l.useKey
		slog.Warn("no contact with any node, trying this node's other key")
	}

	cfg := mesh.Config{Address: self.IP, Key: key}
	for _, m := range state.SortNodes(all) {
		if m.ID != self.ID && m.Key != "" {
			endpoint, try := n.endpoint(ctx, m)
			cfg.Peers = append(cfg.Peers, mesh.Peer{Key: m.Key, IP: m.IP, Endpoint: endpoint, Try: try})
		}
	}
	if st.Configured && cutsOff(l.configured, cfg) {
		// Give the news time to reach everybody over the old connection.
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(n.opt.Timing.KeySwitch):
		}
		n.closeConns(func(c *peerConn) bool { _, ok := all[c.peer]; return !ok })
	}
	if err := n.opt.Network.Configure(cfg); err != nil {
		return err
	}
	l.configured = cfg

	if n.gossipAll(ctx, all) {
		l.connected = time.Now()
	}
	own := n.ownInfo(all)
	n.learn(n.id.ID, gossip{map[string]info{n.id.ID: own}})
	n.remember(all, own.Seen)
	return n.rotate(ctx, self, st, len(all))
}

// remember saves where other nodes were reached. After a restart that is the
// quickest way back, and the only one while no public node is up.
func (n *Node) remember(all map[string]state.Node, seen map[string]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := maps.Clone(n.addresses)
	maps.Copy(now, seen)
	maps.DeleteFunc(now, func(id, _ string) bool { _, ok := all[id]; return !ok })
	if maps.Equal(now, n.addresses) {
		return
	}
	n.addresses = now
	if err := writeJSON(n.opt.Dir, addressFile, now); err != nil {
		slog.Error("cannot save addresses", "error", err)
	}
}

// cutsOff tells whether a connection that works with old ends with new.
func cutsOff(old, new mesh.Config) bool {
	if old.Key != "" && old.Key != new.Key {
		return true
	}
	return slices.ContainsFunc(old.Peers, func(o mesh.Peer) bool {
		return !slices.ContainsFunc(new.Peers, func(p mesh.Peer) bool { return p.IP == o.IP && p.Key == o.Key })
	})
}

// rotate replaces this node's WireGuard key when it is old or an admin asks.
func (n *Node) rotate(ctx context.Context, self state.Node, st mesh.Status, nodes int) error {
	l := &n.links
	since := time.Since(l.rotated)
	if st.Keys.Old != "" && self.Key == st.Keys.Active && l.useKey == "" && since > 60*n.opt.Timing.Heartbeat && (nodes == 1 || time.Since(l.connected) < n.opt.Timing.Heartbeat) {
		return n.opt.Network.DropKey() // the change is long over
	}
	if !self.Rotate && (time.Since(self.KeyAt) < keyLifetime || since < 12*n.opt.Timing.Heartbeat) {
		return nil
	}
	l.rotated = time.Now()
	keys, err := n.opt.Network.NewKey()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, changeTimeout)
	defer cancel()
	self.Key = keys.Next
	if _, err := n.Do(ctx, &state.Command{Op: state.OpNode, Node: &self}); err != nil {
		return fmt.Errorf("cannot change this node's key: %w", err)
	}
	slog.Info("this node has a new network key")
	return nil
}

// endpoint picks where to send WireGuard packets for a node: the current
// address while it works, otherwise the next possible one.
func (n *Node) endpoint(ctx context.Context, m state.Node) (out string, try int) {
	working := false
	n.path(m.ID, func(p *path) {
		working = time.Since(p.directOK) < 3*n.opt.Timing.Heartbeat
		out, try = p.endpoint, p.next
	})
	if working {
		return out, try
	}
	list := n.candidates(ctx, m)
	if len(list) == 0 {
		return out, try
	}
	n.path(m.ID, func(p *path) {
		p.endpoint = list[p.next%len(list)]
		p.next++
		out, try = p.endpoint, p.next
	})
	return out, try
}

// candidates lists addresses where a node may be reachable.
func (n *Node) candidates(ctx context.Context, m state.Node) (out []string) {
	add := func(s string) {
		a, err := netip.ParseAddrPort(s)
		if ip := a.Addr(); err == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() && !ip.IsUnspecified() && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if m.Public() {
		host, port, _ := net.SplitHostPort(m.Endpoint)
		ctx, cancel := context.WithTimeout(ctx, directTimeout)
		defer cancel()
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		for _, ip := range ips {
			add(net.JoinHostPort(ip.Unmap().String(), port))
		}
		return out
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	mine, theirs := map[string]bool{}, false
	host := func(s string) string { h, _, _ := net.SplitHostPort(s); return h }
	fresh := func(i info) bool { return time.Since(i.at) < infoTime*n.opt.Timing.Heartbeat }
	for _, i := range n.infos {
		if fresh(i) && i.Seen[n.id.ID] != "" {
			mine[host(i.Seen[n.id.ID])] = true
		}
	}
	for id, i := range n.infos {
		if s := i.Seen[m.ID]; id != n.id.ID && s != "" && fresh(i) {
			add(s)
			theirs = theirs || mine[host(s)]
		}
	}
	add(n.addresses[m.ID])
	if i := n.infos[m.ID]; theirs && fresh(i) { // both behind the same router, which may not connect them through its outside address
		for _, s := range i.Local[:min(len(i.Local), 8)] {
			add(s)
		}
	}
	slices.Sort(out) // a stable order, so that trying one after the other works
	return out
}

func (n *Node) ownInfo(all map[string]state.Node) info {
	out := info{Seen: map[string]string{}}
	st, err := n.opt.Network.Status()
	if err != nil {
		return out
	}
	for id, m := range all {
		working := false // otherwise the address may only be an attempt
		n.path(id, func(p *path) { working = time.Since(p.directOK) < 3*n.opt.Timing.Heartbeat })
		if p, ok := st.Peers[m.IP]; ok && working && p.Endpoint != "" {
			out.Seen[id] = p.Endpoint
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipnet.IP); ok && ip.Unmap().IsPrivate() {
				out.Local = append(out.Local, netip.AddrPortFrom(ip.Unmap(), uint16(st.Port)).String())
			}
		}
	}
	return out
}

func (n *Node) gossip() gossip {
	n.mu.Lock()
	defer n.mu.Unlock()
	g := gossip{map[string]info{}}
	for id, i := range n.infos {
		if i.Age = time.Since(i.at); i.Age < infoTime*n.opt.Timing.Heartbeat {
			g.Infos[id] = i
		}
	}
	return g
}

func (n *Node) learn(from string, g gossip) {
	all := n.members()
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, i := range g.Infos {
		_, member := all[id]
		if id == n.id.ID && from != n.id.ID || !member || i.Age < 0 || len(i.Seen) > 1000 || len(i.Local) > 100 {
			continue
		}
		if i.at = time.Now().Add(-i.Age); i.at.After(n.infos[id].at) {
			n.infos[id] = i
		}
	}
}

// gossipAll exchanges info over direct connections only, which also shows which
// of them work. It returns whether any does.
func (n *Node) gossipAll(ctx context.Context, all map[string]state.Node) bool {
	mine := n.gossip()
	var wg sync.WaitGroup
	var mu sync.Mutex
	any := false
	for id := range all {
		if id == n.id.ID {
			continue
		}
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, directTimeout)
			defer cancel()
			var theirs gossip
			if n.post(ctx, n.direct, id, "/gossip", mine, &theirs) != nil {
				return
			}
			n.learn(id, theirs)
			first := false
			n.path(id, func(p *path) {
				first = p.directOK.IsZero() || !p.directFail.IsZero()
				p.directOK, p.directFail = time.Now(), time.Time{}
			})
			n.closeConns(func(c *peerConn) bool { return c.relayed && c.peer == id })
			if first {
				slog.Info("direct connection", "node", all[id].Name)
			}
			mu.Lock()
			any = true
			mu.Unlock()
		})
	}
	wg.Wait()
	return any
}
