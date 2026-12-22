package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/hashicorp/raft"

	"wireping/internal/state"
)

// server is a member as raft sees it.
type server struct {
	id      string
	voter   bool
	healthy bool // reports and has nearly all of the log
	silent  time.Duration
}

func (n *Node) servers() ([]server, error) {
	f := n.raft.GetConfiguration()
	if err := f.Error(); err != nil {
		return nil, err
	}
	live, _ := n.live(time.Now())
	last := n.raft.AppliedIndex()
	n.leader.mu.Lock()
	defer n.leader.mu.Unlock()
	var out []server
	for _, s := range f.Configuration().Servers {
		id := string(s.ID)
		r, ok := live[id]
		since := n.leader.since
		if old, known := n.leader.reports[id]; known {
			since = old.at
		}
		out = append(out, server{id, s.Suffrage == raft.Voter, id == n.id.ID || ok && r.Applied+500 > last, time.Since(since)})
	}
	return out, nil
}

// wantedVoters is how many nodes form the majority. An even number would
// tolerate no more failures than one less.
func wantedVoters(members int) int {
	switch {
	case members >= 5:
		return 5
	case members >= 3:
		return 3
	}
	return 1
}

// arrange brings raft in line with the member list, one step at a time.
func (n *Node) arrange(context.Context) {
	servers, err := n.servers()
	if err != nil {
		return
	}
	what, f := n.nextStep(n.members(), servers)
	if f == nil {
		return
	}
	if err := f().Error(); err != nil {
		slog.Warn("cannot change the majority, will try again", "step", what, "error", err)
		return
	}
	slog.Info("changed the majority", "step", what)
}

func (n *Node) nextStep(all map[string]state.Node, servers []server) (string, func() raft.IndexFuture) {
	const wait = changeTimeout
	known := map[string]bool{}
	var voters int
	var spare, lost, extra string // a healthy non-voter, a voter gone for long, the voter to do without
	spares := 0
	for _, s := range servers {
		known[s.id] = true
		if _, ok := all[s.id]; !ok {
			return "remove " + s.id, func() raft.IndexFuture { return n.raft.RemoveServer(raft.ServerID(s.id), 0, wait) }
		}
		switch {
		case s.voter:
			voters++
			if s.silent > n.opt.Timing.Replace && s.id != n.id.ID {
				lost = s.id
			}
			if s.id != n.id.ID && (extra == "" || !s.healthy) {
				extra = s.id
			}
		case s.healthy:
			spare = s.id
			spares++
		}
	}
	for id := range all {
		if !known[id] {
			return "add " + id, func() raft.IndexFuture {
				return n.raft.AddNonvoter(raft.ServerID(id), raft.ServerAddress(id), 0, wait)
			}
		}
	}
	want := wantedVoters(len(all))
	switch {
	case voters > want:
		return "demote " + extra, func() raft.IndexFuture { return n.raft.DemoteVoter(raft.ServerID(extra), 0, wait) }
	case voters < want && spares >= want-voters, lost != "" && spares > 0:
		return "promote " + spare, func() raft.IndexFuture {
			return n.raft.AddVoter(raft.ServerID(spare), raft.ServerAddress(spare), 0, wait)
		}
	}
	return "", nil
}

// canRemove refuses a removal that would leave the cluster without a majority.
// If the leader itself is to go, it first hands over to another node.
func (n *Node) canRemove(all map[string]state.Node, m state.Node) error {
	if len(all) == 1 {
		return errors.New("the last node cannot be removed")
	}
	if _, ready := n.live(time.Now()); !ready {
		return retryable{errNewLeader}
	}
	servers, err := n.servers()
	if err != nil {
		return retryable{err}
	}
	voters, healthy := 0, 0
	var other, offline string
	for _, s := range servers {
		if s.id == m.ID {
			continue
		}
		if _, ok := all[s.id]; !ok {
			return retryable{errors.New("the previous removal is not finished")}
		}
		if s.healthy && (other == "" || s.voter) {
			other = s.id
		}
		if s.voter {
			voters++
			if s.healthy {
				healthy++
			} else {
				offline = all[s.id].Name
			}
		}
	}
	if voters > 0 && healthy*2 <= voters {
		return fmt.Errorf("removing %s now would leave no majority, because %s is offline: remove or repair %s first", m.Name, offline, offline)
	}
	if m.ID != n.id.ID {
		return nil
	}
	if other == "" {
		return errors.New("no other node is ready to take over yet, try again in a minute")
	}
	if voters == 0 {
		if err := n.raft.AddVoter(raft.ServerID(other), raft.ServerAddress(other), 0, changeTimeout).Error(); err != nil {
			return retryable{err}
		}
	}
	if err := n.raft.LeadershipTransferToServer(raft.ServerID(other), raft.ServerAddress(other)).Error(); err != nil {
		return retryable{err}
	}
	return retryable{errNoLeader} // the new leader does the rest
}
