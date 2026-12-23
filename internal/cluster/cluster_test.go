package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"wireping/internal/config"
	"wireping/internal/mesh"
	"wireping/internal/notify"
	"wireping/internal/pki"
	"wireping/internal/state"
)

func message(title string) notify.Message {
	return notify.Message{Severity: "critical", Title: title}
}

func shortly(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	return ctx
}

type site struct {
	*httptest.Server
	down atomic.Bool
}

func newSite(t *testing.T) *site {
	s := &site{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if s.down.Load() {
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// The acceptance test of this phase: the master is needed for nothing.
func TestWorksWithoutTheMaster(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	site := newSite(t)
	if err := l.nodes["three"].node.Apply(l.soon(), l.configYAML(site.URL)); err != nil { // not through the leader
		t.Fatal(err)
	}
	l.eventually("all nodes have the configuration", func() bool { return len(l.running(site.URL)) == 3 })

	l.hub.set(true, "master")
	if err := l.nodes["two"].node.Apply(l.soon(), l.configYAML(site.URL+"/new")); err != nil {
		t.Fatal(err)
	}
	l.eventually("the change is applied", func() bool { return slices.Equal(l.running(site.URL+"/new"), []string{"three", "two"}) })
	site.down.Store(true)
	l.eventually("alerts", func() bool {
		return l.box.count("slack", "Shop is down") == 1 && l.box.count("pagerduty", "trigger") == 1
	})
	l.eventually("the offline node is reported", func() bool { return l.box.count("slack", "Node master is offline") == 1 })
	if err := l.nodes["master"].node.Apply(shortly(t), l.configYAML(site.URL+"/minority")); err == nil {
		t.Error("a node without a majority accepted a change")
	}

	l.hub.set(false, "master")
	l.eventually("the master catches up", func() bool { return len(l.running(site.URL+"/new")) == 3 })
	l.eventually("the master is back", func() bool { return l.box.count("slack", "Node master is back") == 1 })
	site.down.Store(false)
	l.eventually("recovery", func() bool {
		return l.box.count("slack", "Shop is up again") == 1 && l.box.count("pagerduty", "resolve") == 1
	})
	time.Sleep(2 * fast.Claim) // time for repeats
	if a, b := l.box.count("slack", "Shop is"), l.box.count("pagerduty", ""); a != 2 || b != 2 {
		t.Errorf("repeated messages: %d on Slack, %d on PagerDuty", a, b)
	}
}

// Whatever the leader was doing when it died, the alert arrives, and only Slack
// may show it twice.
func TestLeaderDiesDuringAnAlert(t *testing.T) {
	for _, tc := range []struct {
		name    string
		repeats int // allowed on Slack
	}{
		{"before it noticed", 0}, {"after it saved the incident", 0}, {"before sending", 0}, {"after sending", 1}, {"after recording", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "master", "two", "three")
			site := newSite(t)
			if err := l.any().Apply(l.soon(), l.configYAML(site.URL)); err != nil {
				t.Fatal(err)
			}
			l.eventually("all nodes have the configuration", func() bool { return len(l.running(site.URL)) == 3 })
			leader := l.leader()
			var died atomic.Bool
			die := func(from string) error {
				if from == leader.name && !died.Swap(true) || died.Load() && from == leader.name {
					l.hub.set(true, leader.name)
					return errors.New("no route")
				}
				return nil
			}
			switch tc.name {
			case "before it noticed":
				l.hub.set(true, leader.name)
			case "after it saved the incident":
				i := &state.Incident{ID: "test", Org: "acme", Check: "shop", Kind: "down", Opened: time.Now()}
				payload := leader.node.message("test", message("Shop is down"))
				site.down.Store(true)
				if _, err := leader.node.commit(l.soon(), &state.Command{Op: state.OpIncident, Incident: i, Notes: []state.Note{
					{Key: "a", Org: "acme", Incident: "test", Destination: "ops", Payload: payload},
					{Key: "b", Org: "acme", Incident: "test", Destination: "oncall", Payload: payload}}}); err != nil {
					t.Fatal(err)
				}
				l.hub.set(true, leader.name)
			case "before sending":
				l.box.before = die
			case "after sending":
				l.box.after = die
			}
			site.down.Store(true)
			if tc.name == "after recording" {
				l.eventually("alerts recorded", func() bool {
					waiting := 1
					leader.node.fsm.view(func(s *state.State) { waiting = len(s.Notes) })
					return waiting == 0 && l.box.count("pagerduty", "trigger") > 0
				})
				l.hub.set(true, leader.name)
			}
			l.eventually("the alert arrives", func() bool {
				return l.box.count("slack", "Shop is down") > 0 && l.box.count("pagerduty", "trigger") > 0
			})
			l.leader() // somebody took over
			if leader == l.leader() {
				t.Fatal("the test did not stop the leader")
			}
			time.Sleep(2 * fast.Claim)
			l.hub.set(false, leader.name) // it comes back and must not repeat anything either
			time.Sleep(2 * fast.Claim)
			if n := l.box.count("slack", "Shop is down"); n > 1+tc.repeats {
				t.Errorf("%d alerts on Slack: %+v", n, l.box.got)
			}
			site.down.Store(false)
			l.eventually("the recovery arrives", func() bool {
				return l.box.count("slack", "Shop is up") > 0 && l.box.count("pagerduty", "resolve") > 0
			})
			ids := map[string]bool{}
			for _, d := range l.box.got {
				if d.to == "pagerduty" {
					ids[d.dedup] = true
				}
			}
			if len(ids) != 1 {
				t.Errorf("PagerDuty would show %d incidents: %+v", len(ids), l.box.got)
			}
		})
	}
}

// Two nodes that cannot reach each other directly still work together through
// the public one, and switch over once they can.
func TestRelay(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	l.hub.set(true, link("two", "three"))
	two, three := l.nodes["two"].node, l.nodes["three"].node
	l.eventually("two takes the lead", func() bool {
		if l.leader().name != "two" {
			l.leader().node.raft.LeadershipTransferToServer("n2", "n2").Error()
		}
		return l.leader().name == "two"
	})
	if err := three.Apply(l.soon(), l.configYAML("http://127.0.0.1:1/a")); err != nil {
		t.Fatal(err)
	}
	relayed := func() (n int) {
		for _, node := range []*Node{two, three} {
			node.mu.Lock()
			for c := range node.conns {
				if c.relayed {
					n++
				}
			}
			node.mu.Unlock()
		}
		return n
	}
	if relayed() == 0 {
		t.Error("the test did not use a relay")
	}
	l.hub.set(false, link("two", "three"))
	l.eventually("direct connections replace the relay", func() bool { return relayed() == 0 })
	if err := three.Apply(l.soon(), l.configYAML("http://127.0.0.1:1/b")); err != nil {
		t.Fatal(err)
	}
}

func TestRemovingNodes(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three", "four")
	if err := l.any().Apply(l.soon(), l.configYAML("http://127.0.0.1:1")); err != nil {
		t.Fatal(err)
	}
	l.eventually("the configuration is loaded", func() bool { return len(l.running("http://127.0.0.1:1")) == 4 })
	conns := func(n *Node, id string) (count int) {
		n.mu.Lock()
		defer n.mu.Unlock()
		for c := range n.conns {
			if c.peer == id {
				count++
			}
		}
		return count
	}
	knew := 0
	remove := func(from, name string) {
		t.Helper()
		gone := l.nodes[name]
		if err := l.nodes[from].node.Remove(l.soon(), name); err != nil {
			t.Fatal(err)
		}
		delete(l.nodes, name)
		l.eventually(name+" is cut off everywhere", func() bool {
			for _, m := range l.nodes {
				if conns(m.node, gone.node.ID()) > 0 || l.hub.open(m.port, gone.port) {
					return false
				}
			}
			return true
		})
		ended := make(chan error, 1)
		go func() { ended <- gone.stop() }()
		select {
		case <-ended:
		case <-time.After(15 * time.Second):
			t.Fatalf("%s did not stop", name)
		}
		// It keeps its files, so it can start again, but nobody listens to it.
		if m, err := Open(l.options(gone)); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			ended := make(chan error, 1)
			go func() { ended <- m.Run(ctx) }()
			if err := m.Apply(ctx, l.configYAML("http://127.0.0.1:1/evil")); err == nil {
				t.Errorf("%s changed the configuration after its removal", name)
			}
			cancel()
			if errors.Is(<-ended, ErrRemoved) {
				knew++
			}
		}
	}
	remove("two", "four")
	leader := l.leader().name
	other := map[bool]string{true: "two", false: "master"}[leader != "two"]
	remove(other, leader) // the leader hands over first
	l.eventually("one voter is left", func() bool {
		voters := 0
		for _, h := range l.leader().node.health() {
			if h.Voter {
				voters++
			}
		}
		return voters == 1
	})
	leader = l.leader().name
	remove(leader, leader)
	last := l.leader()
	if err := last.node.Remove(l.soon(), last.name); err == nil {
		t.Error("removed the last node")
	}
	if len(l.running("http://127.0.0.1:1")) != 1 {
		t.Error("the configuration was lost")
	}
	if knew == 0 { // the news can get lost, but not every time
		t.Error("no removed node knew that it was removed")
	}
	l.eventually("removals are announced", func() bool { return l.box.count("slack", "was removed from the cluster") == 3 })
}

func TestRemovalNeverCostsTheMajority(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	l.hub.set(true, "three")
	l.eventually("three is offline", func() bool { return !l.leader().node.health()["n3"].Online })
	if err := l.any().Remove(l.soon(), "two"); err == nil || !strings.Contains(err.Error(), "three is offline") {
		t.Errorf("removing two gave %v", err)
	}
	for _, name := range []string{"three", "two"} {
		if err := l.any().Remove(l.soon(), name); err != nil {
			t.Fatalf("removing %s: %v", name, err)
		}
	}
	if err := l.any().Apply(l.soon(), l.configYAML("http://127.0.0.1:1")); err != nil {
		t.Error(err)
	}
}

func TestLostNodeIsReplacedInTheMajority(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three", "four")
	voters := func() (out []string) {
		for id, h := range l.leader().node.health() {
			if h.Voter {
				out = append(out, id)
			}
		}
		slices.Sort(out)
		return out
	}
	var victim, spare string
	for id, h := range l.leader().node.health() {
		if !h.Voter {
			spare = id
		} else if id != l.leader().node.ID() {
			victim = id
		}
	}
	for name, m := range l.nodes {
		if m.node.ID() == victim {
			l.hub.set(true, name)
		}
	}
	l.eventually("the spare node votes instead", func() bool {
		v := voters()
		return len(v) == 3 && slices.Contains(v, spare) && !slices.Contains(v, victim)
	})
}

func TestKeyChange(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	key := func(name string) string { k, _ := l.nodes[name].port.Keys(); return k.Active }
	if err := l.any().Apply(l.soon(), l.configYAML("http://127.0.0.1:1")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"two", l.leader().name} {
		before := key(name)
		if err := l.any().RotateKey(l.soon(), name); err != nil {
			t.Fatal(err)
		}
		l.eventually(name+" has a new key", func() bool { return key(name) != before })
		l.eventually("everybody uses it", func() bool {
			for _, a := range l.nodes {
				for _, b := range l.nodes {
					if a != b && !l.hub.open(a.port, b.port) {
						return false
					}
				}
			}
			return true
		})
		if err := l.nodes[name].node.Apply(l.soon(), l.configYAML("http://127.0.0.1:1/"+name)); err != nil {
			t.Fatal(err)
		}
	}
	l.eventually("the changes are announced", func() bool { return l.box.count("slack", "changed its network key") >= 2 })

	l.hub.set(true, "three")
	l.eventually("three is offline", func() bool { return !l.leader().node.health()["n3"].Online })
	if err := l.any().RotateKey(l.soon(), "two"); err == nil || !strings.Contains(err.Error(), "three is offline") {
		t.Errorf("a key change while a node is offline gave %v", err)
	}
	l.hub.set(false, "three")

	// A node that missed the news about its own new key finds out by trying.
	m := l.nodes["two"]
	l.eventually("three is back", func() bool { return l.leader().node.health()["n3"].Online })
	keys, _ := m.port.NewKey()
	l.eventually("two is not the leader", func() bool {
		if l.leader() == m {
			m.node.raft.LeadershipTransfer().Error()
		}
		return l.leader() != m
	})
	self := m.node.members()["n2"]
	self.Key = keys.Next
	leader := l.leader()
	l.eventually("everybody is online", func() bool { return leader.node.everyoneOnline("") == nil })
	l.hub.set(true, "two")
	if _, err := leader.node.commit(l.soon(), &state.Command{Op: state.OpNode, Node: &self}); err != nil {
		t.Fatal(err)
	}
	l.eventually("the others expect the new key", func() bool {
		for _, name := range []string{"master", "three"} {
			p := l.nodes[name].port
			p.mu.Lock()
			ok := slices.ContainsFunc(p.cfg.Peers, func(p mesh.Peer) bool { return p.Key == keys.Next })
			p.mu.Unlock()
			if !ok {
				return false
			}
		}
		return true
	})
	if m.node.members()["n2"].Key == keys.Next {
		t.Fatal("two heard about its new key")
	}
	l.hub.set(false, "two")
	l.eventually("two tries its other key", func() bool { return key("two") == keys.Next })
	if err := m.node.Apply(l.soon(), l.configYAML("http://127.0.0.1:1/again")); err != nil {
		t.Error(err)
	}
}

// A new cluster has a leader a moment before its first node is in the log.
func TestNothingBeforeTheFirstNode(t *testing.T) {
	t.Parallel()
	l := &lab{T: t, hub: &hub{ports: map[netip.Addr]*port{}, cut: map[string]bool{}}, box: &inbox{}, nodes: map[string]*machine{}}
	m := l.machine("master")
	if err := Init(m.dir, "master", NetworkWireGuard, Public{"127.0.0.1", "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(l.options(m)) // and not Run, which would add it
	if err != nil {
		t.Fatal(err)
	}
	defer n.close()
	l.eventually("it leads", func() bool { return n.raft.State() == raft.Leader })
	var again retryable
	if _, err := n.try(l.soon(), &state.Command{Op: state.OpToken, Token: "x", Until: time.Now().Add(time.Hour)}); !errors.As(err, &again) {
		t.Errorf("a change was saved before the first node: %v", err)
	}
}

func TestJoining(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master")
	master := l.nodes["master"].node
	if err := master.Apply(l.soon(), l.configYAML("http://127.0.0.1:1")); err != nil {
		t.Fatal(err)
	}
	command, err := master.Token(l.soon())
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(command)
	address, token := args[2], args[3]
	try := func(token, name string) error {
		m := l.machine(name)
		defer delete(l.nodes, name)
		err := Join(l.soon(), m.dir, address, token, name, "test", m.port, Public{})
		if err != nil && Exists(m.dir) {
			t.Error("a refused node was set up anyway")
		}
		return err
	}
	if err := try(token, "Bad Name"); err == nil {
		t.Error("accepted an invalid name")
	}
	if err := try(token, "master"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("a second node with the same name: %v", err)
	}
	other := newLab(t, "elsewhere")
	foreign, err := other.nodes["elsewhere"].node.Token(l.soon())
	if err != nil {
		t.Fatal(err)
	}
	if err := try(strings.Fields(foreign)[3], "x"); err == nil || !strings.Contains(err.Error(), "does not belong to the cluster") {
		t.Errorf("a token for another cluster: %v", err)
	}
	if err := try(token, "two"); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := try(token, "three"); err == nil || !strings.Contains(err.Error(), "not valid") {
			t.Errorf("the token worked twice: %v", err)
		}
	}
	l.eventually("the failures raise a warning", func() bool { return l.box.count("slack", "Repeated failed attempts to join") == 1 })
	slowed := false
	for range 2 * joinsPerAddress { // twice, because a new minute may begin
		err = try(token, "three")
		slowed = slowed || err != nil && strings.Contains(err.Error(), "too many attempts")
	}
	if !slowed {
		t.Errorf("guessing is not slowed down: %v", err)
	}
	if n := l.box.count("slack", "joined the cluster"); n != 1 {
		t.Errorf("%d announcements", n)
	}
}

func TestSingleNodeRestarts(t *testing.T) {
	t.Parallel()
	l := &lab{T: t, box: &inbox{}, hub: &hub{cut: map[string]bool{}}, nodes: map[string]*machine{}}
	m := &machine{name: "alone", dir: t.TempDir()}
	l.nodes["alone"] = m
	if err := Init(m.dir, "alone", NetworkSingle, Public{}); err != nil {
		t.Fatal(err)
	}
	site := newSite(t)
	l.run(m)
	if err := m.node.Apply(l.soon(), l.configYAML(site.URL)); err != nil {
		t.Fatal(err)
	}
	site.down.Store(true)
	l.eventually("alert", func() bool { return l.box.count("slack", "Shop is down") == 1 })
	if _, err := Open(l.options(m)); err == nil || !strings.Contains(err.Error(), "already using") {
		t.Errorf("a second process on the same data: %v", err)
	}
	for range 2 {
		m.stop()
		l.run(m)
		l.eventually("the state is back", func() bool { return l.openIncidents(m.node) == 1 && len(l.running(site.URL)) == 1 })
	}
	site.down.Store(false)
	l.eventually("recovery", func() bool { return l.box.count("slack", "Shop is up again") == 1 })
	m.stop()
	if n := l.box.count("slack", "Shop is down"); n != 1 {
		t.Errorf("%d alerts", n)
	}
	// Nothing readable is left in the log.
	log, err := os.ReadFile(filepath.Join(m.dir, "raft", "log.db"))
	if err != nil || bytes.Contains(log, []byte("hooks.slack.com")) {
		t.Errorf("the log contains secrets in plain text (%v)", err)
	}
	if _, err := os.Stat(filepath.Join(m.dir, genesisFile)); err == nil {
		t.Error("the authority's key was left on disk")
	}
}

// A node that worked alone can become the first of a cluster, in the middle of
// a problem, without losing anything or alerting again.
func TestSingleNodeBecomesACluster(t *testing.T) {
	t.Parallel()
	l := &lab{T: t, box: &inbox{}, hub: &hub{ports: map[netip.Addr]*port{}, cut: map[string]bool{}}, nodes: map[string]*machine{}}
	m := l.machine("alone")
	network := m.port
	m.port = nil
	if err := Init(m.dir, "alone", NetworkSingle, Public{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, m := range l.nodes {
			m.stop()
		}
	})
	site := newSite(t)
	l.run(m)
	if err := m.node.Apply(l.soon(), l.configYAML(site.URL)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.node.Token(l.soon()); err == nil {
		t.Error("a node without a network handed out a token")
	}
	site.down.Store(true)
	l.eventually("alert", func() bool { return l.box.count("slack", "Shop is down") == 1 })

	public := Public{"127.0.0.1", freeAddress()}
	if err := m.node.openUp(l.soon(), public); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.node.stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("it did not restart")
	}
	if err := m.stop(); !errors.Is(err, ErrRestart) {
		t.Fatalf("ended with %v", err)
	}
	m.port = network
	l.run(m)
	if err := m.node.openUp(l.soon(), public); err == nil {
		t.Error("it was changed twice")
	}
	for _, name := range []string{"two", "three"} {
		l.join(name)
	}
	l.eventually("everybody has the state", func() bool {
		return l.openIncidents(l.nodes["three"].node) == 1 && len(l.running(site.URL)) == 3
	})
	site.down.Store(false)
	l.eventually("recovery", func() bool { return l.box.count("slack", "Shop is up again") == 1 })
	if n := l.box.count("slack", "Shop is down"); n != 1 {
		t.Errorf("%d alerts", n)
	}
}

// Until a single node that became a cluster has its key in the log, a new node
// would get a member list with which it can never connect.
func TestJoiningWaitsForTheKey(t *testing.T) {
	t.Parallel()
	l := &lab{T: t, box: &inbox{}, hub: &hub{ports: map[netip.Addr]*port{}, cut: map[string]bool{}}, nodes: map[string]*machine{}}
	m := l.machine("alone")
	network := m.port
	m.port = nil
	if err := Init(m.dir, "alone", NetworkSingle, Public{}); err != nil {
		t.Fatal(err)
	}
	l.run(m)
	defer m.stop()
	l.eventually("it is set up", func() bool { return m.node.openUp(l.soon(), Public{"127.0.0.1", "127.0.0.1:1"}) == nil })
	if <-m.node.stopped; !errors.Is(m.stop(), ErrRestart) {
		t.Fatal("it did not restart")
	}
	m.port = network
	n, err := Open(l.options(m)) // and not Run, which would add the key
	if err != nil {
		t.Fatal(err)
	}
	defer n.close()
	if _, err := n.Do(l.soon(), &state.Command{Op: state.OpToken, Token: pki.HashSecret("secret"), Until: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got := make(chan *joinReply, 1)
	go func() {
		pub, _, _ := ed25519.GenerateKey(nil)
		r, err := n.admit(l.soon(), joinRequest{Secret: "secret", Name: "two", Key: newWGKey(), PublicKey: pub, Version: "test", Format: config.Format})
		if err != nil {
			t.Error(err)
		}
		got <- r
	}()
	l.eventually("two is in the log", func() bool { return len(n.members()) == 2 })
	select {
	case r := <-got:
		t.Fatalf("it joined with the members %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if err := n.link(l.soon()); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r != nil && r.Members.Nodes[n.id.ID].Key != network.keys.Active {
		t.Errorf("the members are %+v", r.Members)
	}
}

// Reaching a node over the private network is not enough: every connection
// needs a member's own certificate, from its own address, and only public nodes
// may pass connections on.
func TestWhoMayConnect(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two+", "three")
	node := func(name string) *Node { return l.nodes[name].node }
	if err := node("two").Apply(l.soon(), l.configYAML("http://127.0.0.1:1")); err != nil {
		t.Fatal(err)
	}
	var caKey []byte
	node("master").fsm.view(func(s *state.State) { caKey = s.CAKey })
	issue := func(id string) tls.Certificate {
		pub, key, _ := pki.NewKey()
		cert, err := pki.Issue(node("master").id.CA, caKey, id, pub)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	raw := func(from, to string) net.Conn {
		c, err := l.nodes[from].port.Dial(l.soon(), node(to).members()[node(to).ID()].IP)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	secure := func(c net.Conn, cert tls.Certificate, proto string) net.Conn {
		return tls.Client(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{proto}, InsecureSkipVerify: true})
	}
	// answers sends a request and reports whether the other side reacts to it.
	answers := func(c net.Conn, request, want string) bool {
		defer c.Close()
		if _, err := io.WriteString(c, request); err != nil {
			return false
		}
		got := make([]byte, len(want))
		_, err := io.ReadFull(c, got)
		return err == nil && string(got) == want
	}
	api := func(c net.Conn) bool { return answers(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1") }
	relay := func(c net.Conn, to string) bool { return answers(c, node(to).ID()+"\n", "ok\n") }

	master, two, three := node("master").cert, node("two").cert, node("three").cert
	for _, c := range []struct {
		what string
		want bool
		got  bool
	}{
		{"a member", true, api(secure(raw("three", "two"), three, protoAPI))},
		{"a certificate for an unknown node", false, api(secure(raw("three", "two"), issue("n9"), protoAPI))},
		{"another certificate for a member", false, api(secure(raw("three", "two"), issue("n3"), protoAPI))},
		{"a member at the address of another", false, api(secure(raw("three", "two"), master, protoAPI))},
		{"a public node as relay", true, relay(secure(raw("three", "master"), three, protoRelay), "two")},
		{"another node as relay", false, relay(secure(raw("two", "three"), two, protoRelay), "master")},
		{"relayed by a public node", true, api(secure(secure(raw("master", "two"), master, protoRelayed), three, protoAPI))},
		{"relayed by another node", false, api(secure(secure(raw("three", "two"), three, protoRelayed), three, protoAPI))},
		{"relayed without a certificate of its own", false, api(secure(secure(raw("master", "two"), master, protoRelayed), issue("n3"), protoAPI))},
		{"relayed twice", false, relay(secure(secure(raw("master", "two"), master, protoRelayed), three, protoRelay), "master")},
	} {
		if c.got != c.want {
			t.Errorf("%s: accepted %v, want %v", c.what, c.got, c.want)
		}
	}
	for range 5 { // together with the ones above, enough for a warning
		api(secure(raw("three", "two"), issue("n9"), protoAPI))
	}
	l.eventually("repeated attempts raise a warning", func() bool { return l.box.count("slack", "without a valid node certificate") > 0 })
	if _, err := node("three").client(l.soon(), raw("three", "two"), "n1", protoAPI, false); err == nil || !strings.Contains(err.Error(), "instead of n1") {
		t.Errorf("two passed for the master: %v", err)
	}
	// A member may not do everything either.
	leader := l.leader().node
	name := "two"
	if leader == node("two") {
		name = "three"
	}
	victim := leader.members()[leader.ID()]
	victim.Endpoint = "evil.example:1"
	for want, c := range map[string]state.Command{
		"only change its own record": {Op: state.OpNode, Node: &victim},
		"not allowed":                {Op: state.OpNetwork, Network: NetworkSingle},
	} {
		if err := node(name).post(l.soon(), node(name).api, leader.ID(), "/command", c, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", c.Op, err, want)
		}
	}
	// Removed between the handshake and its registration.
	mine, _ := pair()
	if _, err := node("two").track(tls.Client(mine, &tls.Config{}), "n9", false); !errors.Is(err, errRemoved) {
		t.Errorf("a connection from a removed node was kept: %v", err)
	}
}

// A new leader may have to send alerts before it has loaded the configuration.
func TestAlertsDoNotWaitForTheConfiguration(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master")
	n := l.nodes["master"].node
	if err := n.Apply(l.soon(), l.configYAML("http://127.0.0.1:1")); err != nil {
		t.Fatal(err)
	}
	l.eventually("the configuration is loaded", func() bool { return len(l.running("http://127.0.0.1:1")) == 1 })
	want := n.config().Organizations[0]
	forget := func() { n.mu.Lock(); n.cfg, n.cfgIndex = nil, 0; n.mu.Unlock() }

	forget()
	if o := (*queue)(n).Org(want.ID); o == nil || len(o.Destinations) != len(want.Destinations) {
		t.Errorf("the destinations seem to be gone: %+v", o)
	}
	forget()
	if notes := n.notes(n.config(), "x", "", message("x")); len(notes) == 0 {
		t.Error("nobody would hear about changes to the cluster")
	}
}

// A node of an older version would keep its old configuration, or have none
// after a restart, and could then not even lead.
func TestNewCheckTypesWaitForOldNodes(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	site := newSite(t)
	ping := []byte(strings.Replace(string(l.configYAML(site.URL)), "checks: [", "checks: [{name: Host, type: icmp, address: 127.0.0.1}, ", 1))
	leader := l.leader().node
	name := "two"
	if leader.id.Name == name {
		name = "three"
	}
	old := l.nodes[name]
	id := old.node.id.ID
	old.stop()
	l.eventually("reports of the updated version have expired", func() bool { live, _ := leader.live(time.Now()); _, ok := live[id]; return !ok })
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { // reports like a version that knows nothing of formats
		for ctx.Err() == nil {
			leader.leader.receive(id, report{Full: true, Version: "v0"})
			time.Sleep(10 * time.Millisecond)
		}
	})
	l.eventually("the old node is online", func() bool { return leader.everyoneOnline("") == nil })
	if err := leader.Apply(l.soon(), ping); err == nil || !strings.Contains(err.Error(), "node "+name+" runs version v0") {
		t.Errorf("an old node got a configuration it cannot read: %v", err)
	}
	if err := leader.Apply(l.soon(), l.configYAML(site.URL)); err != nil {
		t.Errorf("a configuration that every version can read: %v", err)
	}
	cancel()
	wg.Wait()
	l.eventually("the old node is offline", func() bool { return leader.everyoneOnline("") != nil })
	if err := leader.Apply(l.soon(), ping); err != nil {
		t.Errorf("a node that is offline must not block changes: %v", err)
	}
	l.run(old)
	l.eventually("the updated node has the new check", func() bool {
		cfg := old.node.config()
		return cfg != nil && cfg.Organizations[0].Checks[0].Type == config.TypeICMP
	})
}

// An update restarts one node after the other. In between, the cluster works.
func TestUpdatingOneNodeAtATime(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	site := newSite(t)
	if err := l.any().Apply(l.soon(), l.configYAML(site.URL)); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"master", "two", "three"} {
		m := l.nodes[name]
		m.stop()
		delete(l.nodes, name)
		if err := l.any().Apply(l.soon(), l.configYAML(fmt.Sprintf("%s/%d", site.URL, i))); err != nil {
			t.Fatalf("no change was possible while %s was down: %v", name, err)
		}
		l.nodes[name] = m
		l.run(m)
		l.eventually("everybody is online again", func() bool { return l.leader().node.everyoneOnline("") == nil })
	}
	l.eventually("everybody has the last change", func() bool { return len(l.running(site.URL+"/2")) == 3 })
	site.down.Store(true)
	l.eventually("alert", func() bool { return l.box.count("slack", "Shop is down") > 0 })
}
