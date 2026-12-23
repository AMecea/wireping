// Package state is the data every node agrees on. Changes go through Apply,
// which must give the same outcome on every node: it uses the time in the
// command, never the clock.
package state

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

const (
	keep         = 365 * 24 * time.Hour
	maxIncidents = 5000 // resolved ones kept, to bound memory
)

type State struct {
	Index       uint64 // log position of the last change
	CACert      []byte
	CAKey       []byte
	Network     string
	Config      []byte // YAML with secrets filled in
	ConfigIndex uint64
	Nodes       map[string]Node
	NodesIndex  uint64 // log position of their last change
	NextNode    int
	Tokens      map[string]time.Time // hash to expiry
	Incidents   map[string]Incident
	Notes       map[int64]Note // not yet delivered
	NextNote    int64
	Sent        map[string]time.Time // keys of messages that must never repeat

	Format       int    // known to all members
	ConfigEdited uint64 // log position of the last change in the dashboard that Config still has, or 0
	Users        map[string]User
	NextUser     int
	Invites      map[string]Invite // by hash of their secret
	Audit        []Entry           // oldest first
}

// Node is a cluster member. It is never changed in place.
type Node struct {
	ID       string // never reused
	Name     string
	IP       netip.Addr
	Key      string // WireGuard public key
	Pin      string // hash of the certificate's public key
	Endpoint string // public host:port for WireGuard, empty if not reachable from outside
	Gateway  string // public host:port where new nodes can join, or empty
	Version  string
	KeyAt    time.Time
	Joined   time.Time
	Rotate   bool   `json:",omitempty"` // should change its key
	Request  string `json:",omitempty"` // the join request it came from
	Format   int    `json:",omitempty"` // that it knew when it joined
}

// Public nodes can be reached from anywhere, so they can relay for others.
func (n Node) Public() bool { return n.Endpoint != "" }

type Incident struct {
	ID, Org, Check, Kind string
	Opened               time.Time
	Resolved             time.Time
	Reason               string
	Fingerprint          string   // certificate expiry only
	Level                int      // certificate expiry only: the warning day reached
	Told                 []string // destinations that heard about it
}

func (i Incident) Open() bool { return i.Resolved.IsZero() }

// Note is one message to one destination.
type Note struct {
	ID          int64
	Key         string
	Org         string
	Incident    string
	Destination string
	Payload     []byte
	Created     time.Time
	Attempts    int
	Due         time.Time
	Claimed     time.Time // reserved for sending until then
}

type Op string

const (
	OpInit     Op = "init"     // CACert, CAKey, Network, Node
	OpConfig   Op = "config"   // Config
	OpToken    Op = "token"    // Token, Until
	OpJoin     Op = "join"     // Token, Node, Notes
	OpNode     Op = "node"     // Node: update own record; Notes
	OpRemove   Op = "remove"   // Node.ID, Notes
	OpRotate   Op = "rotate"   // Node.ID: ask the node to change its key
	OpNetwork  Op = "network"  // Network
	OpIncident Op = "incident" // Incident, Notes
	OpResolve  Op = "resolve"  // Incident.ID, Payload
	OpNotes    Op = "notes"    // Notes
	OpClaim    Op = "claim"    // Limit, Until: when others may send them instead
	OpSent     Op = "sent"     // NoteID
	OpFailed   Op = "failed"   // NoteID: given up
	OpRetry    Op = "retry"    // NoteID, Until
	OpPrune    Op = "prune"

	OpEdit     Op = "edit"     // Config, Base, Org: whose admin may do it, Orgs
	OpUser     Op = "user"     // User: a new one
	OpPassword Op = "password" // User.ID, User.Password
	OpAccess   Op = "access"   // Access
	OpInvite   Op = "invite"   // Invite
	OpUninvite Op = "uninvite" // Invite.ID, Invite.Org
	OpAccept   Op = "accept"   // Token, and User unless it is the Actor
)

type Command struct {
	Op       Op
	At       time.Time
	CACert   []byte    `json:",omitempty"`
	CAKey    []byte    `json:",omitempty"`
	Network  string    `json:",omitempty"`
	Config   []byte    `json:",omitempty"`
	Token    string    `json:",omitempty"`
	Until    time.Time `json:",omitzero"`
	Node     *Node     `json:",omitempty"`
	Incident *Incident `json:",omitempty"`
	Notes    []Note    `json:",omitempty"`
	Payload  []byte    `json:",omitempty"`
	NoteID   int64     `json:",omitempty"`
	Limit    int       `json:",omitempty"`

	Actor  *Actor   `json:",omitempty"`
	Edit   []byte   `json:",omitempty"` // a change for the leader to make, which it replaces with Config
	Base   uint64   `json:",omitempty"` // ConfigIndex that Config was made from
	Edited uint64   `json:",omitempty"` // ConfigEdited of a file that has the changes from the dashboard
	Org    string   `json:",omitempty"`
	Orgs   []string `json:",omitempty"` // all that Config has
	User   *User    `json:",omitempty"`
	Access *Access  `json:",omitempty"`
	Invite *Invite  `json:",omitempty"`
	Audit  []Entry  `json:",omitempty"` // written by the leader, for changes that succeed
}

type Result struct {
	Index uint64
	Error string `json:",omitempty"`
	Node  *Node  `json:",omitempty"`
	Notes []Note `json:",omitempty"`
}

func New() *State {
	return &State{Nodes: map[string]Node{}, Tokens: map[string]time.Time{}, Incidents: map[string]Incident{},
		Notes: map[int64]Note{}, Sent: map[string]time.Time{}, Users: map[string]User{}, Invites: map[string]Invite{}}
}

// ErrOldNode protects the others from a node that would skip some operations.
var ErrOldNode = errors.New("this machine has an older version than the cluster: install the current one first")

// ErrMeanwhile means that somebody else changed the configuration first.
var ErrMeanwhile = errors.New("the configuration was changed at the same time, try again")

func (s *State) Apply(index uint64, c *Command) Result {
	r := Result{Index: index}
	if err := s.apply(index, c, &r); err != nil {
		r.Error = err.Error()
	} else {
		s.record(c.At, c.Audit)
	}
	s.Index = index
	switch c.Op {
	case OpInit, OpJoin, OpNode, OpRemove, OpRotate:
		s.NodesIndex = index
	}
	return r
}

func (s *State) apply(index uint64, c *Command, r *Result) error {
	switch c.Op {
	case OpInit:
		if s.CACert != nil {
			return nil // a restart during setup repeats this
		}
		s.CACert, s.CAKey, s.Network = c.CACert, c.CAKey, c.Network
		s.Nodes[c.Node.ID] = *c.Node
		s.NextNode = 2
	case OpConfig:
		if s.Format >= 2 { // older members would not look at any of this
			if c.Base != s.ConfigIndex {
				return ErrMeanwhile
			}
			s.ConfigEdited = c.Edited
			s.keepMembersOf(c.Orgs)
		}
		s.Config, s.ConfigIndex = c.Config, index
	case OpToken:
		maps.DeleteFunc(s.Tokens, func(_ string, until time.Time) bool { return c.At.After(until) })
		s.Tokens[c.Token] = c.Until
	case OpJoin:
		if c.Node.Format < s.Format {
			return ErrOldNode
		}
		return s.join(c, r)
	case OpNode:
		old, ok := s.Nodes[c.Node.ID]
		if !ok {
			return errors.New("this node was removed from the cluster")
		}
		n := *c.Node
		n.Name, n.IP, n.Pin, n.Joined, n.Request = old.Name, old.IP, old.Pin, old.Joined, old.Request // fixed when joining
		n.KeyAt, n.Rotate = old.KeyAt, old.Rotate
		if n.Key != old.Key {
			n.KeyAt, n.Rotate = c.At, false
		}
		if err := s.unique(n); err != nil {
			return err
		}
		s.Nodes[n.ID] = n
		s.queue(c.At, c.Notes)
	case OpRotate:
		n, ok := s.Nodes[c.Node.ID]
		if !ok {
			return errors.New("no such node")
		}
		n.Rotate = true
		s.Nodes[n.ID] = n
	case OpNetwork:
		s.Network = c.Network
	case OpRemove:
		if _, ok := s.Nodes[c.Node.ID]; !ok {
			return errors.New("no such node")
		}
		if len(s.Nodes) == 1 {
			return errors.New("the last node cannot be removed")
		}
		delete(s.Nodes, c.Node.ID)
		s.queue(c.At, c.Notes)
	case OpIncident:
		s.incident(c)
	case OpResolve:
		i, ok := s.Incidents[c.Incident.ID]
		if !ok || !i.Open() {
			return nil
		}
		i.Resolved = c.At
		s.Incidents[i.ID] = i
		for _, d := range i.Told {
			s.queue(c.At, []Note{{Key: i.ID + "/resolved/" + d, Org: i.Org, Incident: i.ID, Destination: d, Payload: c.Payload}})
		}
	case OpNotes:
		s.queue(c.At, c.Notes)
	case OpClaim:
		r.Notes = s.claim(c.At, c.Until, c.Limit)
	case OpSent:
		delete(s.Notes, c.NoteID)
	case OpFailed:
		if n, ok := s.Notes[c.NoteID]; ok {
			delete(s.Notes, n.ID)
			if i, ok := s.Incidents[n.Incident]; ok { // it did not hear about the problem, so it need not hear about the end
				i.Told = slices.DeleteFunc(slices.Clone(i.Told), func(d string) bool { return d == n.Destination })
				s.Incidents[i.ID] = i
			}
		}
	case OpRetry:
		if n, ok := s.Notes[c.NoteID]; ok {
			n.Due, n.Claimed = c.Until, time.Time{}
			s.Notes[n.ID] = n
		}
	case OpPrune:
		s.prune(c.At)
	case OpEdit, OpUser, OpPassword, OpAccess, OpInvite, OpUninvite, OpAccept:
		return s.accounts(index, c)
	default:
		return fmt.Errorf("unknown operation %q, update this node", c.Op)
	}
	return nil
}

func (s *State) join(c *Command, r *Result) error {
	for _, n := range s.Nodes {
		if n.Request == c.Node.Request && n.Request != "" { // repeated because a leader change hid the answer
			r.Node = &n
			return nil
		}
	}
	until, ok := s.Tokens[c.Token]
	if !ok || c.At.After(until) {
		return errors.New("the token is not valid: it was already used, has expired or is wrong")
	}
	n := *c.Node
	n.ID = fmt.Sprintf("n%d", s.NextNode)
	n.IP = TunnelIP(s.NextNode) // addresses are never reused either
	if err := s.unique(n); err != nil {
		return err
	}
	delete(s.Tokens, c.Token)
	s.NextNode++
	n.Joined, n.KeyAt = c.At, c.At
	s.Nodes[n.ID] = n
	s.queue(c.At, c.Notes)
	r.Node = &n
	return nil
}

// TunnelIP is the private address of the nth node.
func TunnelIP(n int) netip.Addr { return netip.AddrFrom4([4]byte{10, 77, byte(n >> 8), byte(n)}) }

func (s *State) unique(n Node) error {
	for _, o := range s.Nodes {
		switch {
		case o.ID == n.ID:
		case o.Name == n.Name:
			return fmt.Errorf("a node named %s already exists", n.Name)
		case o.IP == n.IP:
			return fmt.Errorf("node %s already uses address %s", o.Name, n.IP)
		case o.Pin == n.Pin, o.Key == n.Key && n.Key != "":
			return fmt.Errorf("node %s already uses this key", o.Name)
		}
	}
	return nil
}

// OpenIncident returns the open incident of a kind, if there is one.
func (s *State) OpenIncident(org, check, kind string) (Incident, bool) {
	for _, i := range s.Incidents {
		if i.Open() && i.Org == org && i.Check == check && i.Kind == kind {
			return i, true
		}
	}
	return Incident{}, false
}

// incident opens an incident or updates an open one. If two leaders in a row
// open the same one, the second has no effect.
func (s *State) incident(c *Command) {
	n := *c.Incident
	if old, ok := s.OpenIncident(n.Org, n.Check, n.Kind); ok {
		if old.ID != n.ID {
			return
		}
		n.Told = old.Told
	}
	for _, d := range s.queue(c.At, c.Notes) {
		if !slices.Contains(n.Told, d) {
			n.Told = append(slices.Clone(n.Told), d)
		}
	}
	s.Incidents[n.ID] = n
}

// queue adds messages, each key only once ever, and returns their destinations.
func (s *State) queue(at time.Time, notes []Note) (added []string) {
	for _, n := range notes {
		if _, done := s.Sent[n.Key]; done {
			continue
		}
		s.Sent[n.Key] = at
		s.NextNote++
		n.ID, n.Created, n.Attempts = s.NextNote, at, 0
		n.Due, n.Claimed = time.Time{}, time.Time{}
		s.Notes[n.ID] = n
		added = append(added, n.Destination)
	}
	return added
}

// due lists messages to send now, oldest first. Messages of one incident to
// one destination keep their order.
func (s *State) due(now time.Time) (out []Note) {
	first := map[[2]string]int64{}
	for _, n := range s.Notes {
		k := [2]string{n.Incident, n.Destination}
		if id, ok := first[k]; n.Incident != "" && (!ok || n.ID < id) {
			first[k] = n.ID
		}
	}
	for _, n := range s.Notes {
		waiting := n.Incident != "" && first[[2]string{n.Incident, n.Destination}] != n.ID
		if !waiting && !n.Due.After(now) && !n.Claimed.After(now) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b Note) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// HasDue avoids writing to the log when there is nothing to claim.
func (s *State) HasDue(now time.Time) bool { return len(s.due(now)) > 0 }

func (s *State) claim(now, until time.Time, limit int) []Note {
	due := s.due(now)
	due = due[:min(limit, len(due))]
	for i := range due {
		due[i].Claimed = until
		due[i].Attempts++
		s.Notes[due[i].ID] = due[i]
	}
	return due
}

func (s *State) prune(now time.Time) {
	old := now.Add(-keep)
	var done []Incident
	for _, i := range s.Incidents {
		if !i.Open() {
			done = append(done, i)
		}
	}
	slices.SortFunc(done, func(a, b Incident) int {
		return cmp.Or(b.Resolved.Compare(a.Resolved), cmp.Compare(a.ID, b.ID)) // newest first
	})
	kept, count, total := map[string][]string{}, map[string]int{}, 0
	for _, i := range done {
		if i.Resolved.Before(old) {
			delete(s.Incidents, i.ID)
			continue
		}
		org := i.Org
		if s.Format < 2 { // as older members do it
			org = ""
		}
		kept[org] = append(kept[org], i.ID)
		count[org]++
		total++
	}
	for ; total > maxIncidents; total-- {
		org := fullest(count)
		count[org]--
		delete(s.Incidents, kept[org][count[org]])
	}
	maps.DeleteFunc(s.Sent, func(_ string, at time.Time) bool { return at.Before(old) })
	maps.DeleteFunc(s.Tokens, func(_ string, until time.Time) bool { return now.After(until) })
	maps.DeleteFunc(s.Invites, func(_ string, i Invite) bool { return now.After(i.Until) })
	s.Audit = slices.DeleteFunc(slices.Clone(s.Audit), func(e Entry) bool { return e.At.Before(old) })
}

// SortedNodes lists members in the order they joined.
func (s *State) SortedNodes() []Node { return SortNodes(s.Nodes) }

func SortNodes(m map[string]Node) []Node {
	return slices.SortedFunc(maps.Values(m), func(a, b Node) int {
		return cmp.Or(cmp.Compare(len(a.ID), len(b.ID)), cmp.Compare(a.ID, b.ID))
	})
}
