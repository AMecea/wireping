package cluster

import (
	"context"
	"errors"
	"sync"
	"time"

	"wireping/internal/config"
	"wireping/internal/limit"
	"wireping/internal/probe"
	"wireping/internal/state"
)

const (
	testTime = 20 * time.Second // the longest that one may run
	testWait = testTime + askTimeout
)

// tests runs checks for people who want to try them. Each node limits its own,
// so that asking through several nodes does not help.
type tests struct {
	each *limit.Limiter // by user
	slot chan struct{}

	mu   sync.Mutex
	orgs map[string]chan struct{} // one at a time, so that a slow one only holds up its own organization
}

func newTests() *tests {
	return &tests{each: limit.New(10, 6*time.Second), slot: make(chan struct{}, 4), orgs: map[string]chan struct{}{}}
}

func (t *tests) of(org string) chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.orgs[org] == nil {
		t.orgs[org] = make(chan struct{}, 1)
	}
	return t.orgs[org]
}

// ErrOften means that somebody has to wait before the next try.
var ErrOften = errors.New("too many tests in a short time, wait a minute")

type trial struct {
	Actor state.Actor
	Org   string
	Check config.CheckForm
}

// Trial is the result of one, or why it did not run.
type Trial struct {
	probe.Result
	Refused string
}

// try runs a check that may not be saved yet. This node decides on its own whether
// the person may do that and which addresses it can reach, whoever forwarded it.
func (n *Node) tryCheck(ctx context.Context, t trial) (Trial, error) {
	refuse := func(err error) (Trial, error) { return Trial{Refused: err.Error()}, nil }
	if err := n.May(&t.Actor, t.Org, state.Admin); err != nil {
		return refuse(err)
	}
	if n.tests.each.Take(t.Actor.User) > 0 {
		return refuse(ErrOften)
	}
	var current []byte
	n.fsm.view(func(s *state.State) { current = s.Config })
	org, check, err := t.Check.Draft(current, t.Org)
	if err != nil {
		return refuse(err)
	}
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	for _, slot := range []chan struct{}{n.tests.of(t.Org), n.tests.slot} {
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		case <-ctx.Done():
			return refuse(errors.New("this node is busy with other tests"))
		}
	}
	return Trial{Result: probe.New(check, org.AllowPrivate, org.Hides().Clean).Run(ctx)}, nil
}

// Test runs a check from every node without saving it or alerting.
func (n *Node) Test(ctx context.Context, a *state.Actor, org string, form *config.CheckForm) ([]Answer[Trial], error) {
	if err := n.May(a, org, state.Admin); err != nil {
		return nil, err
	}
	var current []byte
	n.fsm.view(func(s *state.State) { current = s.Config })
	if _, _, err := form.Draft(current, org); err != nil {
		return nil, err // the same everywhere
	}
	t := trial{*a, org, *form}
	return ask(ctx, n, testWait, "/try", t, func(ctx context.Context) (Trial, error) { return n.tryCheck(ctx, t) }), nil
}
