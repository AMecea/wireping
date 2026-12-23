package dashboard

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wireping/internal/cluster"
	"wireping/internal/config"
	"wireping/internal/monitor"
	"wireping/internal/probe"
	"wireping/internal/state"
	"wireping/internal/store"
)

func slot(n, runs, good int, each time.Duration) store.Slot {
	s := store.Slot{N: n, Runs: runs, Good: good}
	for range good {
		s.Times.Add(each)
	}
	return s
}

func near(got, want float64) bool { return got > want*0.94 && got < want*1.06 }

func TestMerge(t *testing.T) {
	fast := []store.Slot{slot(0, 10, 10, 100*time.Millisecond), slot(2, 10, 5, 100*time.Millisecond)}
	slow := []store.Slot{slot(0, 30, 30, 400*time.Millisecond), slot(-1, 5, 5, 1), slot(3, 5, 5, 1)} // two that do not exist
	got := merge(3, fast, slow)
	if got.Runs != 50 || got.Good != 45 || len(got.Points) != 3 || got.Points[1] != nil {
		t.Fatalf("%+v", got)
	}
	// A percentile of all results, and not the average of two percentiles.
	if p := got.Points[0]; !near(p[0], 400) || p[2] != 40 || p[3] != 40 {
		t.Errorf("first slot %v", p)
	}
	if p := got.Points[2]; !near(p[0], 100) || p[2] != 10 || p[3] != 5 {
		t.Errorf("third slot %v", p)
	}
	if e := merge(2); e.Runs != 0 || e.Median != 0 || len(e.Points) != 2 {
		t.Errorf("without results %+v", e)
	}
}

func TestStates(t *testing.T) {
	cfg, err := config.Parse([]byte(`organizations: [{id: a, paused_tags: [old], checks: [{name: x, url: "https://x.example.com"}, {name: y, type: icmp, address: x.example.com, tags: [old]}, {name: z, type: icmp, address: x.example.com, paused: true}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	o, now := cfg.Organizations[0], time.Now()
	soon, later := now.Add(24*time.Hour), now.Add(48*time.Hour)
	last := func(f probe.Failure, ago time.Duration) *store.Recent {
		r := &store.Recent{Last: &store.Run{At: now.Add(-ago), Failure: f}, Cert: later}
		if f != probe.OK {
			r.Last.Error = "because of " + string(f)
		}
		return r
	}
	open := func(kinds ...string) (out []state.Incident) {
		for _, k := range kinds {
			out = append(out, state.Incident{Kind: k, Reason: k, Opened: now})
		}
		return out
	}
	const s = time.Second
	for _, tc := range []struct {
		name    string
		check   int
		open    []state.Incident
		answers []*store.Recent
		state   string
		detail  string
		seen    int
		of      int
	}{
		{"nothing yet", 0, nil, []*store.Recent{nil, nil}, stateUnknown, "", 0, 0},
		{"fine", 0, nil, []*store.Recent{last(probe.OK, s), last(probe.OK, s), nil}, stateUp, "", 0, 2},
		{"one node fails", 0, nil, []*store.Recent{last(probe.OK, s), last(probe.Down, s)}, stateFailing, "because of down", 1, 2},
		{"one node cannot", 0, nil, []*store.Recent{last(probe.Unable, s), last(probe.OK, s)}, stateUp, "", 0, 2},
		{"no node can", 0, nil, []*store.Recent{last(probe.Unable, s)}, stateUnable, "because of unable", 1, 1},
		{"a failure is worse than being unable", 0, nil, []*store.Recent{last(probe.Unable, s), last(probe.Down, s), last(probe.Unable, s)}, stateFailing, "because of down", 1, 3},
		{"results are old", 0, nil, []*store.Recent{last(probe.OK, time.Hour), last(probe.Down, time.Hour)}, stateUnknown, "", 0, 0},
		{"confirmed", 0, open(monitor.KindExpiry, monitor.KindDown, monitor.KindSlow), []*store.Recent{last(probe.Down, s), last(probe.Down, s)}, stateDown, monitor.KindDown, 2, 2},
		{"slow", 0, open(monitor.KindSlow), []*store.Recent{last(probe.OK, s)}, stateSlow, monitor.KindSlow, 0, 1},
		{"only the certificate ends soon", 0, open(monitor.KindExpiry), []*store.Recent{last(probe.OK, s)}, stateUp, "", 0, 1},
		{"its tag is paused", 1, nil, []*store.Recent{last(probe.OK, s)}, statePaused, "because of a tag", 0, 1},
		{"paused", 2, nil, []*store.Recent{last(probe.Down, s)}, statePaused, "", 1, 1},
	} {
		v := view(o, o.Checks[tc.check], tc.open, tc.answers, 24, now, nil)
		if v.State != tc.state || v.Detail != tc.detail || v.Seen != tc.seen || v.Of != tc.of || len(v.Problems) != len(tc.open) {
			t.Errorf("%s: %s %q %d/%d %v", tc.name, v.State, v.Detail, v.Seen, v.Of, v.Problems)
		}
	}
	other := last(probe.OK, s)
	other.Cert = soon
	if v := view(o, o.Checks[0], nil, []*store.Recent{last(probe.OK, s), other}, 24, now, nil); v.Certificate == nil || v.Certificate.Expires != soon.UnixMilli() || !v.Certificate.Differs {
		t.Errorf("the first certificate to end counts: %+v", v.Certificate)
	}
	if v := view(o, o.Checks[2], nil, []*store.Recent{last(probe.OK, s)}, 24, now, nil); v.Certificate != nil {
		t.Error("a ping has a certificate")
	}
}

// Nodes that do not answer are named, and do not spoil the results of the others.
func TestDetailWithMissingNodes(t *testing.T) {
	cfg, _ := config.Parse([]byte(`organizations: [{id: a, checks: [{name: x, url: "https://x.example.com"}]}]`))
	o, now := cfg.Organizations[0], time.Now()
	p := ranges["24h"](now)
	run := &store.Run{At: now, Failure: probe.Down, Error: "refused"}
	d := detailOf(o, o.Checks[0], nil, []cluster.Answer[*store.History]{
		{Node: "one", Data: &store.History{Recent: store.Recent{Last: run, Slots: []store.Slot{slot(5, 4, 2, time.Second)}}, Failures: []store.Run{*run}}},
		{Node: "two", Missing: cluster.OldVersion},
		{Node: "three", Missing: cluster.Offline},
		{Node: "four"}, // it has never run there
	}, []cluster.Answer[map[string]*store.Recent]{{Node: "one", Data: map[string]*store.Recent{"x": {Last: run}}}, {Node: "two", Missing: cluster.OldVersion}}, p, now, nil)
	if len(d.Nodes) != 4 || d.Nodes[1].Missing != "old version" || d.Nodes[2].Missing != "offline" || d.Nodes[3].Missing != "" || len(d.Nodes[3].Points) != 96 {
		t.Errorf("nodes %+v", d.Nodes)
	}
	if d.All.Runs != 4 || d.All.Points[5][3] != 2 || len(d.Failures) != 1 || d.Failures[0].Node != "one" || d.Check.State != stateFailing {
		t.Errorf("%+v", d)
	}
}

func TestRangesAreValid(t *testing.T) {
	for _, now := range []time.Time{time.Now(), time.Date(2026, 3, 29, 0, 59, 59, 0, time.UTC), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 12, 34, 0, 0, time.FixedZone("half", 5*3600+1800))} {
		for name, f := range ranges {
			p := f(now)
			if end := p.From.Add(p.Step * time.Duration(p.Slots)); !p.Valid() || end.Before(now) || end.Sub(now) > max(time.Hour, 15*time.Minute) {
				t.Errorf("%s at %s: from %s to %s", name, now, p.From, end)
			}
		}
	}
}

func TestCache(t *testing.T) {
	c := newCache()
	var fills atomic.Int32
	get := func(ctx context.Context, key string) (int, error) {
		return cached(ctx, c, "acme", key, func(context.Context) int { time.Sleep(50 * time.Millisecond); return int(fills.Add(1)) })
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := get(gone, "a"); err == nil {
		t.Error("somebody who left still waits")
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if v, err := get(context.Background(), "a"); v != 1 || err != nil {
				t.Errorf("%d, %v", v, err)
			}
		})
	}
	wg.Wait()

	// Many different pages of one organization wait for each other, and not others for them.
	for i := range 40 {
		wg.Go(func() {
			if _, err := get(context.Background(), string(rune('b'+i))); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	if _, err := cached(context.Background(), c, "globex", "other", func(context.Context) int { return 0 }); err != nil || time.Since(start) > 40*time.Millisecond {
		t.Errorf("another organization waited %s, %v", time.Since(start), err)
	}
	wg.Wait()
	if n := fills.Load(); n != 41 || len(c.entries) != orgEntries+1 {
		t.Errorf("filled %d times, %d entries", n, len(c.entries))
	}
}
