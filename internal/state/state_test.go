package state

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

const claimTime = 30 * time.Second

var t0 = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

type machine struct {
	*State
	t *testing.T
	n uint64
}

func start(t *testing.T) *machine {
	m := &machine{New(), t, 0}
	m.do(Command{Op: OpInit, At: t0, CACert: []byte("ca"), Network: "wireguard", Node: &Node{ID: "n1", Name: "master", IP: TunnelIP(1), Pin: "p1", Key: "k1"}}, "")
	return m
}

func (m *machine) do(c Command, wantErr string) Result {
	m.t.Helper()
	m.n++
	r := m.Apply(m.n, &c)
	if (r.Error == "") != (wantErr == "") || !strings.Contains(r.Error, wantErr) {
		m.t.Fatalf("%s: error %q, want %q", c.Op, r.Error, wantErr)
	}
	return r
}

func TestTokensWorkOnce(t *testing.T) {
	m := start(t)
	node := func(name string) *Node { return &Node{Name: name, Pin: "p" + name, Key: "k" + name} }
	m.do(Command{Op: OpToken, At: t0, Token: "a", Until: t0.Add(time.Hour)}, "")
	m.do(Command{Op: OpToken, At: t0, Token: "b", Until: t0.Add(time.Hour)}, "")
	m.do(Command{Op: OpJoin, At: t0, Token: "wrong", Node: node("x")}, "not valid")
	m.do(Command{Op: OpJoin, At: t0, Token: "a", Node: node("master")}, "already exists")
	r := m.do(Command{Op: OpJoin, At: t0, Token: "a", Node: node("two")}, "") // a refused name does not use it up
	if r.Node.ID != "n2" || r.Node.IP != TunnelIP(2) {
		t.Errorf("joined as %+v", r.Node)
	}
	m.do(Command{Op: OpJoin, At: t0, Token: "a", Node: node("three")}, "not valid")
	m.do(Command{Op: OpJoin, At: t0.Add(61 * time.Minute), Token: "b", Node: node("three")}, "not valid")

	m.do(Command{Op: OpToken, At: t0, Token: "c", Until: t0.Add(time.Hour)}, "")
	m.do(Command{Op: OpRemove, At: t0, Node: &Node{ID: "n2"}}, "")
	m.do(Command{Op: OpNode, At: t0, Node: &Node{ID: "n2", Key: "new"}}, "was removed")
	if r := m.do(Command{Op: OpJoin, At: t0, Token: "c", Node: node("two")}, ""); r.Node.ID != "n3" || r.Node.IP != TunnelIP(3) {
		t.Errorf("a returning node must get a new identity and address, got %+v", r.Node)
	}
	m.do(Command{Op: OpRemove, At: t0, Node: &Node{ID: "n3"}}, "")
	m.do(Command{Op: OpRemove, At: t0, Node: &Node{ID: "n1"}}, "last node")
}

func TestNodesCannotChangeTheirIdentity(t *testing.T) {
	m := start(t)
	m.do(Command{Op: OpNode, At: t0, Node: &Node{ID: "n1", Name: "other", IP: TunnelIP(9), Pin: "stolen", Key: "k2", Endpoint: "h:1"}}, "")
	n := m.Nodes["n1"]
	if n.Name != "master" || n.IP != TunnelIP(1) || n.Pin != "p1" || n.Key != "k2" || !n.Public() {
		t.Errorf("%+v", n)
	}
}

func TestNotificationsAreClaimedOnceAndInOrder(t *testing.T) {
	m := start(t)
	inc := Incident{ID: "i1", Org: "acme", Check: "shop", Kind: "down", Opened: t0}
	note := func(key, dest string) Note { return Note{Key: key, Org: "acme", Incident: "i1", Destination: dest} }
	open := Command{Op: OpIncident, At: t0, Incident: &inc, Notes: []Note{note("a", "slack"), note("b", "pager")}}
	m.do(open, "")
	m.do(open, "") // a leader that did not see its command succeed repeats it
	second := inc
	second.ID = "i2" // the next leader reaches the same conclusion on its own
	m.do(Command{Op: OpIncident, At: t0, Incident: &second, Notes: []Note{{Key: "c", Destination: "slack"}}}, "")
	m.do(Command{Op: OpResolve, At: t0, Incident: &Incident{ID: "i1"}}, "")
	m.do(Command{Op: OpResolve, At: t0, Incident: &Incident{ID: "i1"}}, "")

	claim := func(step string, after time.Duration, want ...string) {
		t.Helper()
		var got []string
		for _, n := range m.do(Command{Op: OpClaim, At: t0.Add(after), Until: t0.Add(after + claimTime), Limit: 10}, "").Notes {
			got = append(got, n.Key)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", step, got, want)
		}
	}
	claim("alerts come before recoveries", 0, "a", "b")
	claim("claimed ones are not taken again", claimTime-time.Second)
	claim("the leader died while sending", claimTime, "a", "b")
	later := claimTime + time.Second
	m.do(Command{Op: OpSent, At: t0, NoteID: 2}, "")
	claim("a recovery follows its own alert only", later, "i1/resolved/pager")
	m.do(Command{Op: OpSent, At: t0, NoteID: 4}, "")
	m.do(Command{Op: OpRetry, At: t0, NoteID: 1, Until: t0.Add(5 * time.Minute)}, "")
	claim("waiting to retry", 4*time.Minute)
	claim("retry", 5*time.Minute, "a")
	m.do(Command{Op: OpSent, At: t0, NoteID: 1}, "")
	claim("then its recovery", 5*time.Minute, "i1/resolved/slack")
	m.do(Command{Op: OpSent, At: t0, NoteID: 3}, "")
	if len(m.Notes) != 0 || len(m.Incidents) != 1 {
		t.Errorf("left over: %v %v", m.Notes, m.Incidents)
	}
	m.do(open, "")
	claim("a message is never queued twice", time.Hour)
}

func TestPrune(t *testing.T) {
	m := start(t)
	for id, resolved := range map[string]time.Time{"open": {}, "old": t0.Add(-keep - time.Hour), "recent": t0} {
		m.Incidents[id] = Incident{ID: id, Resolved: resolved}
	}
	m.Sent["old"], m.Sent["new"] = t0.Add(-keep-time.Hour), t0
	m.do(Command{Op: OpPrune, At: t0}, "")
	if len(m.Incidents) != 2 || m.Incidents["old"].ID != "" || len(m.Sent) != 1 {
		t.Errorf("%v %v", m.Incidents, m.Sent)
	}
}

// Every node must compute the same state, including one that starts from a snapshot.
func TestSnapshotContinuesIdentically(t *testing.T) {
	a := start(t)
	inc := Incident{ID: "i", Org: "o", Check: "c", Kind: "down", Opened: t0}
	a.do(Command{Op: OpIncident, At: t0, Incident: &inc, Notes: []Note{{Key: "k", Destination: "d", Incident: "i"}}}, "")
	b := &machine{New(), t, a.n}
	raw, _ := json.Marshal(a.State)
	json.Unmarshal(raw, b.State)
	for _, m := range []*machine{a, b} {
		m.do(Command{Op: OpClaim, At: t0, Until: t0.Add(claimTime), Limit: 5}, "")
		m.do(Command{Op: OpToken, At: t0, Token: "x", Until: t0.Add(time.Hour)}, "")
		m.do(Command{Op: OpJoin, At: t0, Token: "x", Node: &Node{Name: "two", Pin: "q"}}, "")
	}
	ja, _ := json.Marshal(a.State)
	jb, _ := json.Marshal(b.State)
	if string(ja) != string(jb) {
		t.Errorf("states differ:\n%s\n%s", ja, jb)
	}
}
