package cluster

import (
	"context"
	"time"

	"wireping/internal/config"
	"wireping/internal/state"
)

// queue gives the notifier access to the messages in the shared state.
type queue Node

func (q *queue) node() *Node { return (*Node)(q) }

func (q *queue) Claim(limit int) ([]state.Note, error) {
	n, waiting := q.node(), false
	n.fsm.view(func(s *state.State) { waiting = s.HasDue(time.Now()) })
	if !waiting || n.config() == nil { // without a configuration, nobody knows where to send them
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), changeTimeout)
	defer cancel()
	r, err := n.commit(ctx, &state.Command{Op: state.OpClaim, Limit: limit, Until: time.Now().Add(n.opt.Timing.Claim).UTC()}) // never through another leader: that one sends itself
	return r.Notes, err
}

func (q *queue) Finish(id int64, delivered bool) error {
	op := state.OpFailed
	if delivered {
		op = state.OpSent
	}
	return q.save(&state.Command{Op: op, NoteID: id})
}

func (q *queue) Retry(id int64, at time.Time) error {
	return q.save(&state.Command{Op: state.OpRetry, NoteID: id, Until: at.UTC()})
}

// save also works after this node has lost the leadership, which avoids that
// the next leader repeats the message.
func (q *queue) save(c *state.Command) error {
	ctx, cancel := context.WithTimeout(context.Background(), changeTimeout)
	defer cancel()
	_, err := q.node().Do(ctx, c)
	return err
}

func (q *queue) Org(id string) *config.Org {
	if cfg := q.node().config(); cfg != nil {
		return cfg.Org(id)
	}
	return nil
}
