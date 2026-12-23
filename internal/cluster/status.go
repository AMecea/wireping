package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/hashicorp/raft"

	"wireping/internal/config"
	"wireping/internal/state"
	"wireping/internal/store"
)

// Health is what the leader knows about a node.
type Health struct {
	Voter   bool
	Online  bool
	Silent  time.Duration
	Running string // version, which can be newer than the one it joined with
}

func (n *Node) health() map[string]Health {
	out := map[string]Health{}
	servers, err := n.servers()
	if err != nil || n.raft.State() != raft.Leader {
		return out
	}
	live, _ := n.live(time.Now())
	for _, s := range servers {
		r, ok := live[s.id]
		out[s.id] = Health{Voter: s.voter, Online: ok, Silent: s.silent, Running: r.Version}
	}
	return out
}

type Status struct {
	Node    string
	Leader  string // empty if there is none
	Network string
	Nodes   []NodeStatus
	Checks  []CheckStatus
	Waiting int // messages not delivered yet
}

type NodeStatus struct {
	state.Node
	Health
	Direct bool // connected to this node without a relay
}

type CheckStatus struct {
	Org, ID, Name string
	Paused        bool
	Problems      []string // open incidents
	store.Summary          // as measured by this node
}

// Nodes returns the status without the checks.
func (n *Node) Nodes(ctx context.Context) *Status {
	out := &Status{Node: n.id.Name, Network: n.id.Network}
	leader, health := n.leaderHealth(ctx)
	all := n.members()
	out.Leader = all[leader].Name
	for _, m := range state.SortNodes(all) {
		s := NodeStatus{Node: m, Health: health[m.ID], Direct: m.ID == n.id.ID}
		n.path(m.ID, func(p *path) { s.Direct = s.Direct || time.Since(p.directOK) < 3*n.opt.Timing.Heartbeat })
		out.Nodes = append(out.Nodes, s)
	}
	n.fsm.view(func(s *state.State) { out.Waiting = len(s.Notes) })
	return out
}

func (n *Node) Status(ctx context.Context) (*Status, error) {
	out := n.Nodes(ctx)
	problems := map[[2]string][]string{}
	n.fsm.view(func(s *state.State) {
		for _, i := range s.Incidents {
			if i.Open() {
				problems[[2]string{i.Org, i.Check}] = append(problems[[2]string{i.Org, i.Check}], i.Kind+": "+i.Reason)
			}
		}
	})
	cfg := n.config()
	if cfg == nil {
		return out, nil
	}
	for _, o := range cfg.Organizations {
		for _, c := range o.Checks {
			sum, err := n.store.Summary(o.ID, c.ID, time.Now().Add(-24*time.Hour))
			if err != nil {
				return nil, err
			}
			p := problems[[2]string{o.ID, c.ID}]
			slices.Sort(p)
			out.Checks = append(out.Checks, CheckStatus{o.ID, c.ID, c.Name, o.PausedCheck(c), p, sum})
		}
	}
	return out, nil
}

// ErrEdited means that applying a file would undo changes from the dashboard.
var ErrEdited = errors.New(`the configuration was changed in the dashboard and this file does not have that change: get the current one with "wireping config", repeat your change there and apply that, or use -force to undo what others did`)

// Apply validates the content of a file and gives it to all nodes.
func (n *Node) Apply(ctx context.Context, file []byte) error { return n.apply(ctx, file, false) }

func (n *Node) apply(ctx context.Context, file []byte, force bool) error {
	for {
		var current []byte
		var index, edited uint64
		n.fsm.view(func(s *state.State) { current, index, edited = s.Config, s.ConfigIndex, s.ConfigEdited })
		yaml, revision, err := config.Fill(file, slices.Concat([]byte{}, current))
		if err != nil {
			return err
		}
		if _, err := config.Parse(yaml); err != nil {
			return err
		}
		if string(current) == string(yaml) {
			return nil
		}
		if revision < edited {
			if !force {
				return ErrEdited
			}
			edited = 0 // the changes are gone, and files without a revision rule again
		}
		_, err = n.Do(ctx, &state.Command{Op: state.OpConfig, Config: yaml, Base: index, Edited: edited})
		if err == nil || err.Error() != state.ErrMeanwhile.Error() {
			return err
		}
		select { // look again at what the others did
		case <-ctx.Done():
			return err
		case <-time.After(n.opt.Timing.Election / 20):
		}
	}
}

// export returns the configuration as a file for Apply, without secrets.
func (n *Node) export() ([]byte, error) {
	var current []byte
	var index uint64
	n.fsm.view(func(s *state.State) { current, index = s.Config, s.ConfigIndex })
	return config.Export(current, index)
}

// find accepts a node's name or ID.
func (n *Node) find(name string) (*state.Node, error) {
	for _, m := range n.members() {
		if m.Name == name || m.ID == name {
			return &state.Node{ID: m.ID}, nil
		}
	}
	return nil, fmt.Errorf("no node named %q", name)
}

func (n *Node) Remove(ctx context.Context, name string) error {
	return n.about(ctx, state.OpRemove, name)
}

func (n *Node) RotateKey(ctx context.Context, name string) error {
	return n.about(ctx, state.OpRotate, name)
}

func (n *Node) about(ctx context.Context, op state.Op, name string) error {
	m, err := n.find(name)
	if err != nil {
		return err
	}
	if n.opt.Network == nil {
		return errors.New("this is a single node")
	}
	_, err = n.Do(ctx, &state.Command{Op: op, Node: m})
	return err
}
