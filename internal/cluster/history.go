package cluster

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"wireping/internal/config"
	"wireping/internal/state"
	"wireping/internal/store"
)

// askTimeout is how long people wait for a node that may be gone.
const askTimeout = 4 * time.Second

// Reasons why a node's answer is missing.
const (
	Offline     = "offline"
	OldVersion  = "old version" // it does not know the question
	Unreachable = "unreachable"
)

// Answer is what one node said. Every node only has its own results.
type Answer[T any] struct {
	Node    string // name
	Missing string // why there is no answer, or empty
	Data    T
}

// ask puts a question to all nodes, this one included. It never fails: nodes
// that do not answer in time are missing.
func ask[T any](ctx context.Context, n *Node, limit time.Duration, path string, in any, own func(context.Context) (T, error)) []Answer[T] {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	_, health := n.leaderHealth(ctx)
	members := state.SortNodes(n.members())
	out := make([]Answer[T], len(members))
	var wg sync.WaitGroup
	for i, m := range members {
		a := &out[i]
		a.Node = m.Name
		if h, known := health[m.ID]; known && !h.Online && h.Silent > n.opt.Timing.Live && m.ID != n.id.ID {
			a.Missing = Offline
			continue
		}
		wg.Go(func() {
			var err error
			if m.ID == n.id.ID {
				a.Data, err = own(ctx)
			} else {
				err = n.send(ctx, n.api, m.ID, path, in, &a.Data)
			}
			switch {
			case errors.Is(err, errUnknownPath):
				a.Missing = OldVersion
			case err != nil:
				a.Missing = Unreachable
			}
		})
	}
	wg.Wait()
	return out
}

// leaderHealth returns the leader's ID and what it knows about the nodes. The ID
// is empty if there is no leader, or if it does not answer.
func (n *Node) leaderHealth(ctx context.Context) (string, map[string]Health) {
	health := map[string]Health{}
	_, id := n.raft.LeaderWithID()
	if string(id) == n.id.ID {
		return n.id.ID, n.health()
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout/2)
	defer cancel()
	if id == "" || n.send(ctx, n.api, string(id), "/health", struct{}{}, &health) != nil {
		return "", health
	}
	return string(id), health
}

// question is what one node asks another about results.
type question struct {
	Org, Check string
	store.Period
}

type recent = map[string]*store.Recent

// Recent returns a summary of an organization's checks from every node.
func (n *Node) Recent(ctx context.Context, org string, p store.Period) []Answer[recent] {
	return ask(ctx, n, askTimeout, "/recent", question{Org: org, Period: p}, func(ctx context.Context) (recent, error) { return n.store.Recent(ctx, org, p) })
}

// History returns the details of one check from every node. A node on which it
// has never run answers with nil.
func (n *Node) History(ctx context.Context, org, check string, p store.Period) []Answer[*store.History] {
	return ask(ctx, n, askTimeout, "/history", question{org, check, p}, func(ctx context.Context) (*store.History, error) { return n.store.History(ctx, org, check, p) })
}

// Config returns the current configuration, or nil. It must not be changed.
func (n *Node) Config() *config.Config { return n.config() }

// Incidents lists those of an organization that match, latest first.
func (n *Node) Incidents(org string, match func(*state.Incident) bool) (out []state.Incident) {
	n.fsm.view(func(s *state.State) {
		for _, i := range s.Incidents {
			if i.Org == org && match(&i) {
				out = append(out, i)
			}
		}
	})
	slices.SortFunc(out, func(a, b state.Incident) int {
		if c := b.Opened.Compare(a.Opened); c != 0 {
			return c
		}
		return b.Resolved.Compare(a.Resolved)
	})
	return out
}

// Waiting counts an organization's messages that are not delivered yet.
func (n *Node) Waiting(org string) (count int) {
	n.fsm.view(func(s *state.State) {
		for _, m := range s.Notes {
			if m.Org == org {
				count++
			}
		}
	})
	return count
}

// Changes returns two numbers that grow: with the shared state, and with the
// results of this node.
func (n *Node) Changes() (shared, results uint64) {
	n.fsm.view(func(s *state.State) { shared = s.Index })
	return shared, n.store.Saved()
}
