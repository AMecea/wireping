package store

import (
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"uptimed/internal/probe"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestHistogramPercentiles(t *testing.T) {
	var a, b Histogram
	var all []float64
	for i := range 5000 {
		d := time.Duration(math.Exp(rand.NormFloat64()*0.6+5) * float64(time.Millisecond))
		all = append(all, float64(d))
		if i%2 == 0 {
			a.Add(d)
		} else {
			b.Add(d)
		}
	}
	h := decode(a.encode())
	other := decode(b.encode())
	h.Merge(&other)
	slices.Sort(all)
	for _, p := range []float64{0.5, 0.95} {
		exact := all[int(p*float64(len(all)))]
		if off := math.Abs(float64(h.Percentile(p))/exact - 1); off > 0.06 {
			t.Errorf("percentile %.2f is off by %.1f%%", p, off*100)
		}
	}
	var empty Histogram
	if back := decode(empty.encode()); back != empty || empty.Percentile(0.5) != 0 || decode(nil) != empty {
		t.Error("empty histogram")
	}
	var edge Histogram
	edge.Add(0)
	edge.Add(time.Hour)
	if decode(edge.encode()) != edge {
		t.Error("first and last buckets are lost")
	}
}

func TestResultsAndRetention(t *testing.T) {
	s := open(t)
	pk, err := s.Register("acme", "shop")
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.Register("acme", "shop"); again != pk {
		t.Error("a check lost its history on restart")
	}
	if other, _ := s.Register("other", "shop"); other == pk {
		t.Error("two organizations share results")
	}
	now := time.Now()
	add := func(ago time.Duration, f probe.Failure) {
		r := probe.Result{At: now.Add(-ago), Failure: f, Error: string(f), Timing: probe.Timing{Total: 200 * time.Millisecond},
			Cert: &probe.CertInfo{NotAfter: now.Add(time.Hour)}}
		if err := s.AddResult(pk, r); err != nil {
			t.Fatal(err)
		}
	}
	add(400*24*time.Hour, probe.OK)
	add(8*24*time.Hour, probe.OK)
	for range 8 {
		now = now.Add(time.Second)
		add(0, probe.OK)
	}
	now = now.Add(time.Second)
	add(0, probe.Down)
	got, err := s.Summary("acme", "shop", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got.Runs != 9 || got.Good != 8 || got.Failure != "down" || got.Median < 190*time.Millisecond || got.Median > 210*time.Millisecond || got.CertExpires.IsZero() {
		t.Errorf("summary %+v", got)
	}
	if err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	var results, hours int
	s.db.QueryRow(`SELECT (SELECT count(*) FROM results), (SELECT count(DISTINCT hour) FROM hourly)`).Scan(&results, &hours)
	if results != 9 || hours < 2 || hours > 3 { // 8 days old: only its summary is kept
		t.Errorf("after pruning: %d results, %d hours", results, hours)
	}
}

func TestNotificationsAreSentOnceAndInOrder(t *testing.T) {
	s := open(t)
	now := time.Now()
	i := &Incident{ID: "i1", Org: "acme", CheckID: "shop", Kind: "down", Opened: now}
	note := func(key, dest string) Notification {
		return Notification{Key: key, Destination: dest, Payload: []byte("{}"), Created: now}
	}
	for range 2 { // the same alert twice is stored once
		if err := s.SaveIncident(i, []Notification{note("a", "slack"), note("b", "pager")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ResolveIncident(i, now, nil); err == nil {
		t.Fatal("a notification that cannot be stored must be an error, not silently dropped")
	}
	if err := s.ResolveIncident(i, now, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	claim := func(at time.Time) (keys []string) {
		t.Helper()
		notes, err := s.Claim(at, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range notes {
			keys = append(keys, n.Key)
		}
		slices.Sort(keys)
		return keys
	}
	equal := func(step string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", step, got, want)
		}
	}
	equal("alerts come before recoveries", claim(now), "a", "b")
	equal("claimed ones are not taken again", claim(now.Add(ClaimTime/2)))
	// The program crashed while sending: nobody marked them, so they go out again.
	later := now.Add(ClaimTime + time.Second)
	equal("after a crash", claim(later), "a", "b")
	s.MarkSent(2, later)
	equal("recovery only after its alert", claim(later), "i1/resolved/pager")
	s.MarkSent(3, later)
	s.RetryAt(1, later.Add(time.Minute), "slack is down")
	equal("waiting to retry", claim(later.Add(40*time.Second)))
	equal("retry", claim(later.Add(2*time.Minute)), "a")
	s.MarkSent(1, later)
	equal("then the recovery", claim(later.Add(2*time.Minute)), "i1/resolved/slack")
	if open, _ := s.OpenIncidents(); len(open) != 0 {
		t.Error("incident is still open")
	}
}
