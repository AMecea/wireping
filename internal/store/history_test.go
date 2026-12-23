package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wireping/internal/probe"
	"wireping/internal/store"
	"wireping/internal/store/storetest"
)

func open(t testing.TB) *store.Store {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func add(t testing.TB, s *store.Store, org, id string, at time.Time, f probe.Failure, total time.Duration) {
	t.Helper()
	pk, err := s.Register(org, id)
	if err != nil {
		t.Fatal(err)
	}
	r := probe.Result{At: at, Failure: f, Error: string(f), Timing: probe.Timing{DNS: total / 4, Total: total}}
	if err := s.AddResult(pk, r); err != nil {
		t.Fatal(err)
	}
}

func TestHistory(t *testing.T) {
	s := open(t)
	now := time.Now()
	hour := now.Truncate(time.Hour).Add(-3 * time.Hour)
	add(t, s, "acme", "shop", hour.Add(time.Minute), probe.OK, 100*time.Millisecond)
	add(t, s, "acme", "shop", hour.Add(20*time.Minute), probe.Down, time.Second)
	add(t, s, "acme", "shop", hour.Add(21*time.Minute), probe.Unable, time.Second)
	add(t, s, "acme", "shop", hour.Add(61*time.Minute), probe.OK, 200*time.Millisecond)
	add(t, s, "acme", "shop", hour.Add(62*time.Minute), probe.BadCert, time.Second)
	add(t, s, "other", "shop", hour.Add(time.Minute), probe.OK, 9*time.Second)
	ctx := context.Background()

	for _, p := range []store.Period{
		{From: hour, Step: 15 * time.Minute, Slots: 8},
		{From: hour, Step: time.Hour, Slots: 2},
	} {
		h, err := s.History(ctx, "acme", "shop", p)
		if err != nil {
			t.Fatal(err)
		}
		runs, good := 0, 0
		var all store.Histogram
		for _, slot := range h.Slots {
			runs, good = runs+slot.Runs, good+slot.Good
			all.Merge(&slot.Times)
		}
		if runs != 4 || good != 2 {
			t.Errorf("step %s: %d of %d good", p.Step, good, runs)
		}
		if got := all.Percentile(1); got < 190*time.Millisecond || got > 210*time.Millisecond {
			t.Errorf("step %s: slowest %s", p.Step, got)
		}
		if h.Last.Failure != probe.BadCert || h.Passed.Timing.DNS != 50*time.Millisecond || len(h.Failures) != 3 || h.Failures[2].Failure != probe.Down {
			t.Errorf("last %+v, passed %+v, failures %+v", h.Last, h.Passed, h.Failures)
		}
		if last := h.Slots[len(h.Slots)-1]; !p.From.Add(time.Duration(last.N) * p.Step).Equal(hour.Add(time.Hour)) {
			t.Errorf("step %s: last slot is %d", p.Step, last.N)
		}
	}

	day := store.Period{From: hour, Step: time.Hour, Slots: 24}
	recent, err := s.Recent(ctx, "acme", day)
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 1 || len(recent["shop"].Slots) != 2 || recent["shop"].Last.Failure != probe.BadCert {
		t.Errorf("recent %+v", recent["shop"])
	}
	b, _ := json.Marshal(recent) // the way to another node
	var back map[string]*store.Recent
	if err := json.Unmarshal(b, &back); err != nil || back["shop"].Slots[0] != recent["shop"].Slots[0] {
		t.Errorf("lost on the way: %v", err)
	}
	if h, err := s.History(ctx, "acme", "nothing", day); h != nil || err != nil {
		t.Errorf("unknown check: %+v, %v", h, err)
	}
}

// A period decides how much is read, and it can come from another node.
func TestPeriodsAreLimited(t *testing.T) {
	s := open(t)
	hour := time.Now().Truncate(time.Hour)
	for _, p := range []store.Period{
		{},
		{From: hour, Step: time.Second, Slots: 10},
		{From: hour, Step: time.Hour, Slots: 401},
		{From: hour, Step: time.Hour, Slots: -1},
		{From: hour, Step: 90 * time.Minute, Slots: 2},
		{From: hour, Step: 15 * time.Minute, Slots: 97},
		{From: hour.Add(time.Minute), Step: time.Hour, Slots: 2},
		{From: hour, Step: 1 << 62, Slots: 400},
	} {
		if _, err := s.History(context.Background(), "acme", "shop", p); err == nil {
			t.Errorf("accepted %+v", p)
		}
		if _, err := s.Recent(context.Background(), "acme", p); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}

func checks(n int) (out []storetest.Check) {
	for i := range n {
		out = append(out, storetest.Check{ID: fmt.Sprintf("check-%d", i), Interval: 30 * time.Second, Usual: 200 * time.Millisecond, Fails: 0.001})
	}
	return out
}

var year = store.Period{Step: 24 * time.Hour, Slots: 365, From: time.Now().Truncate(24*time.Hour).AddDate(0, 0, -364)}

// BenchmarkYear reads a year of generated results of 50 checks, one every 30
// seconds. It takes a while to generate them:
//
//	go test -run - -bench Year ./internal/store
func BenchmarkYear(b *testing.B) {
	dir := b.TempDir()
	if err := storetest.Fill(dir, "acme", checks(50), time.Now()); err != nil {
		b.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "wireping.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Logf("database: %d MB", info.Size()>>20)
	s, err := store.Open(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	hour := time.Now().Truncate(time.Hour)
	for _, bc := range []struct {
		name string
		read func() (int, error)
	}{
		{"overview of 50 checks", func() (int, error) {
			r, err := s.Recent(ctx, "acme", store.Period{From: hour.Add(-23 * time.Hour), Step: time.Hour, Slots: 24})
			return len(r), err
		}},
		{"one check for a day", func() (int, error) {
			h, err := s.History(ctx, "acme", "check-7", store.Period{From: hour.Add(-23 * time.Hour), Step: 15 * time.Minute, Slots: 96})
			return len(h.Slots), err
		}},
		{"one check for a year", func() (int, error) {
			h, err := s.History(ctx, "acme", "check-7", year)
			return len(h.Slots), err
		}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if n, err := bc.read(); err != nil || n < 50 {
					b.Fatal(n, err)
				}
			}
		})
	}
	// Results arrive while somebody reads a year of every check, all the time.
	b.Run("saving a result meanwhile", func(b *testing.B) {
		ctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		for r := range 4 {
			go func() {
				for i := r; ctx.Err() == nil; i++ {
					s.History(ctx, "acme", fmt.Sprintf("check-%d", i%50), year)
				}
				done <- struct{}{}
			}()
		}
		pk, _ := s.Register("acme", "check-0")
		var longest time.Duration
		for b.Loop() {
			start := time.Now()
			if err := s.AddResult(pk, probe.Result{At: start, Timing: probe.Timing{Total: time.Millisecond}}); err != nil {
				b.Fatal(err)
			}
			longest = max(longest, time.Since(start))
		}
		b.ReportMetric(float64(longest.Microseconds())/1000, "ms-longest")
		cancel()
		for range 4 {
			<-done
		}
	})
}
