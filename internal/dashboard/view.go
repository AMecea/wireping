package dashboard

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"wireping/internal/cluster"
	"wireping/internal/config"
	"wireping/internal/monitor"
	"wireping/internal/probe"
	"wireping/internal/state"
	"wireping/internal/store"
)

func sortStrings(s []string) { slices.Sort(s) }

func sortOrgs(o []orgInfo) {
	slices.SortFunc(o, func(a, b orgInfo) int { return strings.Compare(a.Name, b.Name) })
}

// list never is null in JSON.
func list(s []string) []string { return append([]string{}, s...) }

func ms(d time.Duration) float64 { return math.Round(float64(d)/float64(time.Millisecond)*10) / 10 }

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// cache keeps the merged answers of all nodes for a moment. Many people with
// open pages then cost as much as one. It holds nothing about permissions.
type cache struct {
	mu      sync.Mutex
	entries map[string]*entry
	slots   chan struct{} // few at once, so that they do not add up in memory
}

type entry struct {
	org   string
	done  chan struct{}
	at    time.Time // when it was done
	value any
}

const (
	fresh      = 2 * time.Second
	maxEntries = 16
	orgEntries = 6 // so that one organization's pages do not push out those of others
	orgFills   = 2 // at once
)

func newCache() *cache {
	return &cache{entries: map[string]*entry{}, slots: make(chan struct{}, 2*orgFills)}
}

// open returns the entry for key, and whether the caller has to fill it. If there
// is no room, it returns another entry to wait for instead.
func (c *cache) open(org, key string) (e *entry, fill bool, wait chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil && (e.at.IsZero() || time.Since(e.at) <= fresh) {
		return e, false, nil
	}
	delete(c.entries, key)
	mine, filling := 0, 0
	var busy, own, oldest string // keys
	older := func(k, than string) bool { return than == "" || c.entries[k].at.Before(c.entries[than].at) }
	for k, e := range c.entries {
		if e.org == org {
			mine++
		}
		switch {
		case e.at.IsZero():
			if e.org == org {
				filling++
				busy = k
			} else if busy == "" {
				busy = k
			}
			continue
		case e.org == org && older(k, own):
			own = k
		}
		if older(k, oldest) {
			oldest = k
		}
	}
	if mine >= orgEntries {
		oldest = own
	}
	if full := mine >= orgEntries || len(c.entries) >= maxEntries; filling >= orgFills || full && oldest == "" {
		return nil, false, c.entries[busy].done
	} else if full {
		delete(c.entries, oldest)
	}
	e = &entry{org: org, done: make(chan struct{})}
	c.entries[key] = e
	return e, true, nil
}

// cached returns the value for key, and calls fill if there is none that is fresh.
func cached[T any](ctx context.Context, c *cache, org, key string, fill func(context.Context) T) (value T, err error) {
	for {
		e, empty, wait := c.open(org, key)
		if empty {
			go func() { // not for one person only: they may leave while others wait
				c.slots <- struct{}{}
				defer func() { <-c.slots }()
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				v := fill(ctx)
				c.mu.Lock()
				e.value, e.at = v, time.Now()
				c.mu.Unlock()
				close(e.done)
			}()
		}
		if e != nil {
			wait = e.done
		}
		select {
		case <-wait:
			if e != nil {
				return e.value.(T), nil
			}
		case <-ctx.Done():
			return value, ctx.Err()
		}
	}
}

type nodeInfo struct {
	Name    string `json:"name"`
	Missing string `json:"missing,omitempty"`
}

// split is a response time and its parts, in milliseconds.
type split struct {
	DNS      float64 `json:"dns"`
	Connect  float64 `json:"connect"`
	TLS      float64 `json:"tls"`
	Wait     float64 `json:"wait"`
	Download float64 `json:"download"`
	Total    float64 `json:"total"`
}

func splitOf(t probe.Timing) split {
	return split{ms(t.DNS), ms(t.Connect), ms(t.TLS), ms(t.Wait), ms(t.Download), ms(t.Total)}
}

type run struct {
	At      int64  `json:"at"`
	Failure string `json:"failure,omitempty"`
	Error   string `json:"error,omitempty"`
	Status  int    `json:"status,omitempty"`
	Timing  split  `json:"timing"`
}

func runOf(r *store.Run, hide config.Hider) *run {
	if r == nil {
		return nil
	}
	return &run{r.At.UnixMilli(), string(r.Failure), hide.Clean(r.Error), r.Status, splitOf(r.Timing)}
}

// point is what a graph shows for one slot: median and 95th percentile in
// milliseconds, runs and good runs. It is null without runs.
type point []float64

func pointOf(s *store.Slot) point {
	return point{ms(s.Times.Percentile(0.5)), ms(s.Times.Percentile(0.95)), float64(s.Runs), float64(s.Good)}
}

// series sums up a period: one point for each slot, and all of them together.
type series struct {
	Runs   int     `json:"runs"`
	Good   int     `json:"good"`
	Median float64 `json:"median"`
	P95    float64 `json:"p95"`
	Points []point `json:"points"`
}

// merge adds the results of several nodes together.
func merge(slots int, all ...[]store.Slot) series {
	sums := make([]store.Slot, slots)
	var total store.Slot
	for _, list := range all {
		for i := range list {
			s := &list[i]
			if s.N < 0 || s.N >= slots { // another node could send anything
				continue
			}
			for _, to := range []*store.Slot{&sums[s.N], &total} {
				to.Runs += s.Runs
				to.Good += s.Good
				to.Times.Merge(&s.Times)
			}
		}
	}
	p := pointOf(&total)
	out := series{total.Runs, total.Good, p[0], p[1], make([]point, slots)}
	for i := range sums {
		if sums[i].Runs > 0 {
			out.Points[i] = pointOf(&sums[i])
		}
	}
	return out
}

type tag struct {
	Name   string `json:"name"`
	Paused bool   `json:"paused"`
	Checks int    `json:"checks"`
}

func tagsOf(o *config.Org) []tag {
	count := map[string]int{}
	for _, c := range o.Checks {
		for _, t := range c.Tags {
			count[t]++
		}
	}
	for t := range o.TagAlerts {
		count[t] += 0
	}
	for _, t := range o.PausedTags {
		count[t] += 0
	}
	out := []tag{}
	for t, n := range count {
		out = append(out, tag{t, slices.Contains(o.PausedTags, t), n})
	}
	slices.SortFunc(out, func(a, b tag) int { return strings.Compare(a.Name, b.Name) })
	return out
}

type problem struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Since  int64  `json:"since"`
}

type certificate struct {
	Expires int64 `json:"expires"`
	Differs bool  `json:"differs,omitempty"` // between nodes
	Warn    int   `json:"warn,omitempty"`    // days before the end at which alerts start
}

// checkView is a check in a list.
type checkView struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Type        string       `json:"type"`
	Target      string       `json:"target"`
	Tags        []string     `json:"tags"`
	State       string       `json:"state"`
	Detail      string       `json:"detail,omitempty"`
	Since       int64        `json:"since,omitempty"`
	Seen        int          `json:"seen,omitempty"` // nodes with this problem, of all that have results
	Of          int          `json:"of,omitempty"`
	Problems    []problem    `json:"problems"`
	Certificate *certificate `json:"certificate,omitempty"`
	Last        int64        `json:"last,omitempty"`
	series
}

// States of a check, the worst first.
const (
	stateDown    = "down"
	stateCert    = "certificate"
	stateFailing = "failing" // for some nodes, or not for long enough to alert
	stateSlow    = "slow"
	stateUnable  = "unable" // the nodes cannot run it
	stateUnknown = "unknown"
	stateUp      = "up"
	statePaused  = "paused"
)

// view describes a check from its configuration, its open incidents and what
// each node said last.
func view(o *config.Org, c *config.Check, open []state.Incident, answers []*store.Recent, slots int, now time.Time, hide config.Hider) checkView {
	v := checkView{ID: c.ID, Name: c.Name, Type: c.Type, Target: hide.Clean(c.ShownTarget()), Tags: list(c.Tags), State: stateUnknown, Problems: []problem{}}
	var all [][]store.Slot
	var failed, unable, good int
	var reason *store.Run
	old := now.Add(-max(5*time.Minute, 3*c.Interval+c.Timeout))
	for _, a := range answers {
		if a == nil {
			continue
		}
		all = append(all, a.Slots)
		if a.Last == nil {
			continue
		}
		v.Last = max(v.Last, a.Last.At.UnixMilli())
		if !a.Cert.IsZero() && c.HasCertificate() {
			at := a.Cert.UnixMilli()
			if v.Certificate == nil {
				v.Certificate = &certificate{Expires: at}
			} else if at != v.Certificate.Expires {
				v.Certificate.Differs = true
				v.Certificate.Expires = min(v.Certificate.Expires, at)
			}
		}
		if a.Last.At.Before(old) {
			continue
		}
		switch a.Last.Failure {
		case probe.OK:
			good++
		case probe.Unable:
			unable++
		default:
			failed++
		}
		if a.Last.Failure != probe.OK && (reason == nil || reason.Failure == probe.Unable) {
			reason = a.Last
		}
	}
	v.series = merge(slots, all...)
	if v.Certificate != nil && len(c.Certificate.WarnDays) > 0 {
		v.Certificate.Warn = slices.Max(c.Certificate.WarnDays)
	}
	v.Of = failed + unable + good
	switch {
	case failed > 0:
		v.State, v.Detail, v.Seen = stateFailing, hide.Clean(reason.Error), failed
	case unable > 0 && good == 0:
		v.State, v.Detail, v.Seen = stateUnable, hide.Clean(reason.Error), unable
	case good > 0:
		v.State = stateUp
	}
	for _, kind := range []string{monitor.KindExpiry, monitor.KindSlow, monitor.KindCert, monitor.KindDown} { // the last one wins
		for _, i := range open {
			if i.Kind != kind {
				continue
			}
			p := problem{kind, hide.Clean(i.Reason), i.Opened.UnixMilli()}
			v.Problems = append([]problem{p}, v.Problems...)
			if kind != monitor.KindExpiry {
				v.State, v.Detail, v.Since = map[string]string{monitor.KindSlow: stateSlow, monitor.KindCert: stateCert, monitor.KindDown: stateDown}[kind], p.Reason, p.Since
			}
		}
	}
	if o.PausedCheck(c) {
		v.State, v.Detail, v.Since = statePaused, "", 0
		if !c.Paused {
			v.Detail = "because of a tag"
		}
	}
	return v
}

// lastHours is a period of whole slots that ends with the current hour.
func lastHours(now time.Time, step time.Duration, slots int) store.Period {
	return store.Period{From: now.Truncate(time.Hour).Add(time.Hour - step*time.Duration(slots)), Step: step, Slots: slots}
}

func nodesOf[T any](answers []cluster.Answer[T]) []nodeInfo {
	out := []nodeInfo{}
	for _, a := range answers {
		out = append(out, nodeInfo{a.Node, a.Missing})
	}
	return out
}

func (s *server) openIncidents(org string) map[string][]state.Incident {
	open := map[string][]state.Incident{}
	for _, i := range s.node.Incidents(org, func(i *state.Incident) bool { return i.Open() }) {
		open[i.Check] = append(open[i.Check], i)
	}
	return open
}

func (s *server) overview(c *call) (any, error) {
	const slots = 24
	now := time.Now()
	p := lastHours(now, time.Hour, slots)
	answers, err := cached(c.r.Context(), s.cache, c.org, "overview "+c.org, func(ctx context.Context) []cluster.Answer[map[string]*store.Recent] {
		return s.node.Recent(ctx, c.org, p)
	})
	if err != nil {
		return nil, err
	}
	open, hide := s.openIncidents(c.org), c.cfg.Hides()
	checks := []checkView{}
	for _, k := range c.cfg.Checks {
		each := make([]*store.Recent, len(answers))
		for i, a := range answers {
			each[i] = a.Data[k.ID]
		}
		checks = append(checks, view(c.cfg, k, open[k.ID], each, slots, now, hide))
	}
	return map[string]any{"now": now.UnixMilli(), "from": p.From.UnixMilli(), "step": p.Step.Milliseconds(), "checks": checks, "tags": tagsOf(c.cfg),
		"nodes": nodesOf(answers), "waiting": s.node.Waiting(c.org)}, nil
}

// ranges that people can look at. A day comes from single results, everything
// longer from hourly summaries.
var ranges = map[string]func(now time.Time) store.Period{
	"24h": func(now time.Time) store.Period {
		const step, slots = 15 * time.Minute, 96
		return store.Period{From: now.Truncate(step).Add(step - step*slots), Step: step, Slots: slots}
	},
	"7d":   func(now time.Time) store.Period { return lastHours(now, time.Hour, 7*24) },
	"30d":  func(now time.Time) store.Period { return lastHours(now, 6*time.Hour, 30*4) },
	"365d": func(now time.Time) store.Period { return lastHours(now, 24*time.Hour, 365) },
}

type nodeHistory struct {
	nodeInfo
	series
	Last   *run  `json:"last,omitempty"`
	Passed *run  `json:"passed,omitempty"`
	Cert   int64 `json:"certificate,omitempty"`
}

type failure struct {
	Node string `json:"node"`
	run
}

type detail struct {
	Check    checkView      `json:"check"`
	Settings checkSettings  `json:"settings"`
	Range    string         `json:"range"`
	Now      int64          `json:"now"`
	From     int64          `json:"from"`
	Step     int64          `json:"step"`
	All      series         `json:"all"`
	Nodes    []nodeHistory  `json:"nodes"`
	Failures []failure      `json:"failures"`
	History  []incidentView `json:"incidents"`
}

type checkSettings struct {
	Interval float64  `json:"interval"` // in ms, like all times
	Timeout  float64  `json:"timeout"`
	Limit    float64  `json:"limit,omitempty"` // when it counts as slow
	Retries  int      `json:"retries"`
	Alerts   []string `json:"alerts"`
}

func (s *server) check(c *call) (any, error) {
	i := slices.IndexFunc(c.cfg.Checks, func(k *config.Check) bool { return k.ID == c.r.PathValue("check") })
	if i < 0 {
		return nil, errNotFound
	}
	k := c.cfg.Checks[i]
	span := cmp.Or(c.r.URL.Query().Get("range"), "24h")
	period, ok := ranges[span]
	if !ok {
		return nil, badRequest("unknown range")
	}
	now := time.Now()
	p := period(now)
	// The merged result is much smaller than the answers, which are gone after this.
	open, hide := s.openIncidents(c.org)[k.ID], c.cfg.Hides()
	shared, _ := s.node.Changes() // so that a new incident shows at once
	d, err := cached(c.r.Context(), s.cache, c.org, fmt.Sprint("check ", c.org, " ", k.ID, " ", span, " ", shared), func(ctx context.Context) *detail {
		answers := s.node.History(ctx, c.org, k.ID, p)
		day := s.node.Recent(ctx, c.org, lastHours(now, time.Hour, 24))
		return detailOf(c.cfg, k, open, answers, day, p, now, hide)
	})
	if err != nil {
		return nil, err
	}
	out := *d
	out.Range, out.Now = span, now.UnixMilli()
	out.History = []incidentView{}
	for n, i := range s.node.Incidents(c.org, func(i *state.Incident) bool { return i.Check == k.ID }) {
		if n == 20 {
			break
		}
		out.History = append(out.History, incidentOf(i, k.Name, hide))
	}
	return out, nil
}

func detailOf(o *config.Org, k *config.Check, open []state.Incident, answers []cluster.Answer[*store.History], day []cluster.Answer[map[string]*store.Recent],
	p store.Period, now time.Time, hide config.Hider) *detail {
	recent := make([]*store.Recent, len(day))
	for i, a := range day {
		recent[i] = a.Data[k.ID]
	}
	d := &detail{Check: view(o, k, open, recent, 24, now, hide), From: p.From.UnixMilli(), Step: p.Step.Milliseconds(), Nodes: []nodeHistory{}, Failures: []failure{},
		Settings: checkSettings{Interval: ms(k.Interval), Timeout: ms(k.Timeout), Limit: ms(k.Expect.MaxResponseTime), Retries: monitor.Retries(k, len(answers)), Alerts: []string{}}}
	for _, to := range o.AlertsFor(k) {
		d.Settings.Alerts = append(d.Settings.Alerts, to.Name)
	}
	var all [][]store.Slot
	for _, a := range answers {
		h := nodeHistory{nodeInfo: nodeInfo{a.Node, a.Missing}}
		if a.Data == nil {
			h.series = merge(p.Slots)
		} else {
			h.series = merge(p.Slots, a.Data.Slots)
			h.Last, h.Passed, h.Cert = runOf(a.Data.Last, hide), runOf(a.Data.Passed, hide), unix(a.Data.Cert)
			all = append(all, a.Data.Slots)
			for i := range a.Data.Failures {
				d.Failures = append(d.Failures, failure{a.Node, *runOf(&a.Data.Failures[i], hide)})
			}
		}
		d.Nodes = append(d.Nodes, h)
	}
	d.All = merge(p.Slots, all...)
	slices.SortStableFunc(d.Failures, func(a, b failure) int { return cmp.Compare(b.At, a.At) })
	d.Failures = d.Failures[:min(len(d.Failures), 50)]
	return d
}

type incidentView struct {
	ID       string   `json:"id"`
	Check    string   `json:"check"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Reason   string   `json:"reason"`
	Opened   int64    `json:"opened"`
	Resolved int64    `json:"resolved,omitempty"`
	Told     []string `json:"told"`
}

func incidentOf(i state.Incident, name string, hide config.Hider) incidentView {
	return incidentView{i.ID, i.Check, cmp.Or(name, i.Check), i.Kind, hide.Clean(i.Reason), i.Opened.UnixMilli(), unix(i.Resolved), list(i.Told)}
}

func (s *server) incidents(c *call) (any, error) {
	names := map[string]string{}
	var hide config.Hider
	if c.cfg != nil {
		hide = c.cfg.Hides()
		for _, k := range c.cfg.Checks {
			names[k.ID] = k.Name
		}
	} else {
		for _, n := range s.node.Nodes(c.r.Context()).Nodes {
			names[n.ID] = n.Name
		}
	}
	all := s.node.Incidents(c.org, func(*state.Incident) bool { return true })
	open, closed := []incidentView{}, []incidentView{}
	more := false
	limit := limitOf(c.r.URL.Query(), 2000)
	for _, i := range all {
		switch v := incidentOf(i, names[i.Check], hide); {
		case i.Open():
			open = append(open, v)
		case len(closed) < limit:
			closed = append(closed, v)
		default:
			more = true
		}
	}
	return map[string]any{"now": time.Now().UnixMilli(), "open": open, "closed": closed, "more": more}, nil
}

type nodeView struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Online  bool   `json:"online"`
	Known   bool   `json:"known"` // whether anybody can tell
	Silent  int64  `json:"silent,omitempty"`
	Link    string `json:"link,omitempty"`
	Version string `json:"version"`
	This    bool   `json:"this,omitempty"`
	Joined  int64  `json:"joined"`
}

// nodes shows what everybody may know about the cluster: no keys and no addresses.
func (s *server) nodes(c *call) (any, error) {
	st, err := cached(c.r.Context(), s.cache, "", "nodes", func(ctx context.Context) *cluster.Status { return s.node.Nodes(ctx) })
	if err != nil {
		return nil, err
	}
	out := []nodeView{}
	single := st.Network == cluster.NetworkSingle
	voters, online := 0, 0
	for _, n := range st.Nodes {
		v := nodeView{Name: n.Name, Role: "standby", Online: n.Online, Known: st.Leader != "", Version: n.Running, This: n.Name == st.Node, Joined: unix(n.Joined)}
		if n.Voter {
			v.Role = "voter"
			voters++
			if n.Online {
				online++
			}
		}
		if n.Name == st.Leader {
			v.Role = "leader"
		}
		if v.This {
			v.Online, v.Known = true, true
			v.Version = s.opt.Version
		}
		if v.Known && !v.Online {
			v.Silent = n.Silent.Milliseconds()
		} else if !v.This && v.Known {
			v.Link = "relayed"
			if n.Direct {
				v.Link = "direct"
			}
		}
		out = append(out, v)
	}
	return map[string]any{"now": time.Now().UnixMilli(), "nodes": out, "single": single, "leader": st.Leader != "", "voters": voters, "online": online}, nil
}
