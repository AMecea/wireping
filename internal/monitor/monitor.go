// Package monitor runs checks on every node and lets the leader decide, from
// what all nodes see, when an incident starts and ends.
package monitor

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"slices"
	"sync"
	"time"

	"wireping/internal/config"
	"wireping/internal/probe"
	"wireping/internal/store"
)

// Kinds of incident. A check can have one open incident of each.
const (
	KindDown   = "down"
	KindCert   = "certificate"
	KindExpiry = "certificate_expiry"
	KindSlow   = "slow"
)

const (
	parallel       = 20 // checks running at once, over all organizations
	parallelPerOrg = 10 // so that one organization's slow checks leave room for others
	confirmations  = 3  // for changes that are not urgent
)

// Vote is what one node has concluded about one kind of problem of a check.
type Vote struct {
	Org, Check string
	Rev        string // of the check's definition
	Kind       string
	Bad        bool            `json:",omitempty"`
	Since      time.Time       `json:",omitzero"`
	Reason     string          `json:",omitempty"`
	Cert       *probe.CertInfo `json:",omitempty"` // expiry only: the one that ends first
}

type checkID struct{ org, check string }

// Scheduler runs the checks on this node.
type Scheduler struct {
	node    string
	store   *store.Store
	slots   chan struct{}
	changed chan struct{}
	wg      sync.WaitGroup

	mu      sync.Mutex
	stopped bool
	alone   bool // no other node can confirm a failure
	runners map[checkID]*runner
	orgs    map[string]chan struct{}
	hiders  map[string]config.Hider // by organization
}

func NewScheduler(node string, st *store.Store) *Scheduler {
	return &Scheduler{node: node, store: st, slots: make(chan struct{}, parallel), changed: make(chan struct{}, 1),
		runners: map[checkID]*runner{}, orgs: map[string]chan struct{}{}, hiders: map[string]config.Hider{}}
}

// Apply starts, stops and restarts checks to match cfg. Unchanged ones go on.
func (s *Scheduler) Apply(cfg *config.Config, nodes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	s.alone = nodes <= 1
	perOrg := parallelPerOrg
	if len(cfg.Organizations) == 1 {
		perOrg = parallel
	}
	wanted := map[checkID]bool{}
	for _, o := range cfg.Organizations {
		s.hiders[o.ID] = o.Hides()
		if cap(s.orgs[o.ID]) != perOrg {
			s.orgs[o.ID] = make(chan struct{}, perOrg)
		}
		for _, c := range o.Checks {
			if o.PausedCheck(c) {
				continue
			}
			id := checkID{o.ID, c.ID}
			wanted[id] = true
			if old := s.runners[id]; old != nil {
				if old.check.Rev == c.Rev && old.orgSlots == s.orgs[o.ID] {
					continue
				}
				old.stop()
			}
			pk, err := s.store.Register(o.ID, c.ID)
			if err != nil {
				slog.Error("cannot store results", "org", o.ID, "check", c.ID, "error", err)
			}
			r := newRunner(s, o, c)
			r.pk, r.orgSlots = pk, s.orgs[o.ID]
			ctx, cancel := context.WithCancel(context.Background())
			r.stop = cancel
			s.runners[id] = r
			s.wg.Go(func() { r.run(ctx) })
		}
	}
	for id, r := range s.runners {
		if !wanted[id] {
			r.stop()
			delete(s.runners, id)
		}
	}
	s.wake()
}

// Stop ends all checks and waits for them.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	s.stopped = true
	for _, r := range s.runners {
		r.stop()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Changed signals that Votes has something new.
func (s *Scheduler) Changed() <-chan struct{} { return s.changed }

func (s *Scheduler) wake() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *Scheduler) Votes() (out []Vote) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.runners {
		for _, v := range r.votes {
			out = append(out, v)
		}
	}
	return out
}

// runner runs one check and follows its state.
type runner struct {
	*Scheduler
	org      *config.Org
	check    *config.Check
	pk       int64
	prober   *probe.Prober
	orgSlots chan struct{}
	stop     func()

	votes     map[string]Vote      // by kind, guarded by Scheduler.mu
	bad, good map[string]int       // results in a row, by kind
	since     map[string]time.Time // first bad result in a row, by kind
	certs     []*probe.CertInfo    // latest ones seen
	unable    bool                 // this machine could not run the check last time
}

func newRunner(s *Scheduler, o *config.Org, c *config.Check) *runner {
	hide := func(text string) string { // also what became a secret after this check was started
		s.mu.Lock()
		h := s.hiders[o.ID]
		s.mu.Unlock()
		return h.Clean(text)
	}
	return &runner{Scheduler: s, org: o, check: c, prober: probe.New(c, o.AllowPrivate, hide),
		votes: map[string]Vote{}, bad: map[string]int{}, good: map[string]int{}, since: map[string]time.Time{}}
}

func (r *runner) run(ctx context.Context) {
	// The node is part of the name, so that nodes take turns over the interval.
	base := time.Now().Add(offset(r.org.ID+"/"+r.check.ID+"/"+r.node, r.check.Interval))
	next := base
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		res, ok := r.probe(ctx)
		if !ok {
			return
		}
		if err := r.store.AddResult(r.pk, res); err != nil {
			slog.Error("cannot save result", "org", r.org.ID, "check", r.check.ID, "error", err)
		}
		now := time.Now()
		if r.handle(res) {
			next = now.Add(r.check.RetryDelay)
		} else {
			next = nextRun(base, r.check.Interval, now)
		}
	}
}

// offset spreads checks over the interval, always the same way.
func offset(name string, interval time.Duration) time.Duration {
	h := fnv.New64a()
	h.Write([]byte(name))
	return time.Duration(h.Sum64() % uint64(interval))
}

func nextRun(base time.Time, interval time.Duration, now time.Time) time.Time {
	if now.Before(base) {
		return base
	}
	return base.Add((now.Sub(base)/interval + 1) * interval)
}

// probe waits for a free slot and runs the check. It returns false if ctx
// ended, because an interrupted check says nothing about the target.
func (r *runner) probe(ctx context.Context) (res probe.Result, ok bool) {
	for _, slots := range []chan struct{}{r.orgSlots, r.slots} {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-ctx.Done():
			return res, false
		}
	}
	res = r.prober.Run(ctx)
	return res, ctx.Err() == nil
}

// handle updates the votes from a result. A result only counts for the kinds it
// says something about. It returns true if a failure still has to be confirmed,
// so the check should run again soon.
func (r *runner) handle(res probe.Result) (confirm bool) {
	if res.Failure == probe.Unable {
		r.withdraw(res.Error)
		return false
	}
	r.unable = false
	switch res.Failure {
	case probe.Down:
		confirm = r.count(KindDown, true, res.Error, res.At)
	case probe.BadCert:
		confirm = r.count(KindCert, true, res.Error, res.At)
	default:
		r.count(KindDown, false, "", res.At)
		r.count(KindCert, false, "", res.At)
		r.count(KindSlow, res.Slow, fmt.Sprintf("took %s, limit is %s",
			res.Timing.Total.Round(time.Millisecond), r.check.Expect.MaxResponseTime), res.At)
	}
	switch {
	case res.Cert == nil && res.Failure == probe.OK:
		r.certs = nil
		r.vote(Vote{Kind: KindExpiry})
	case res.Cert != nil && res.At.Before(res.Cert.NotAfter): // an expired one is an invalid certificate instead
		// Servers behind one address can have different certificates, so a
		// renewal counts once the old one has not been seen for a while.
		r.certs = append(r.certs, res.Cert)
		r.certs = r.certs[max(0, len(r.certs)-confirmations):]
		r.vote(Vote{Kind: KindExpiry, Cert: slices.MinFunc(r.certs, func(a, b *probe.CertInfo) int { return a.NotAfter.Compare(b.NotAfter) })})
	}
	return confirm
}

func (r *runner) count(kind string, bad bool, reason string, at time.Time) (confirm bool) {
	openAfter, closeAfter := confirmations, confirmations
	if kind != KindSlow {
		openAfter, closeAfter = r.retries()+1, 1
	}
	if !bad {
		r.bad[kind] = 0
		if r.good[kind]++; r.good[kind] >= closeAfter {
			r.vote(Vote{Kind: kind})
		}
		return false
	}
	r.good[kind] = 0
	if r.bad[kind]++; r.bad[kind] == 1 {
		r.since[kind] = at
	}
	if r.bad[kind] < openAfter {
		return kind != KindSlow
	}
	r.vote(Vote{Kind: kind, Bad: true, Since: r.since[kind], Reason: reason})
	return false
}

// retries is how often this node asks again before it reports a failure. With
// other nodes to confirm it, once is enough.
func (r *runner) retries() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Retries(r.check, map[bool]int{true: 1, false: 2}[r.alone])
}

// Retries returns how often a check that fails is tried again before a node
// calls it down. Without another node to ask, that is more often.
func Retries(c *config.Check, nodes int) int {
	switch {
	case c.Retries != nil:
		return *c.Retries
	case nodes == 1:
		return 3
	}
	return 1
}

// withdraw takes all votes back, because this node does not know any more how
// the target is.
func (r *runner) withdraw(reason string) {
	if !r.unable {
		slog.Warn("cannot run check, so this node does not vote on it", "org", r.org.ID, "check", r.check.ID, "error", reason)
	}
	r.unable = true
	clear(r.bad)
	clear(r.good)
	clear(r.since)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.votes) > 0 {
		clear(r.votes)
		r.wake()
	}
}

func (r *runner) vote(v Vote) {
	v.Org, v.Check, v.Rev = r.org.ID, r.check.ID, r.check.Rev
	r.mu.Lock()
	defer r.mu.Unlock()
	old, voted := r.votes[v.Kind]
	if voted && old.Bad == v.Bad && (old.Cert == nil) == (v.Cert == nil) && (v.Cert == nil || old.Cert.Fingerprint == v.Cert.Fingerprint) {
		return
	}
	r.votes[v.Kind] = v
	r.wake()
}
