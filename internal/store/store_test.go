package store

import (
	"database/sql"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"wireping/internal/probe"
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
	now = now.Add(time.Second)
	add(0, probe.Unable)
	if u, _ := s.Summary("acme", "shop", now.Add(-24*time.Hour)); u.Runs != 9 || u.Good != 8 || u.Failure != "unable" || u.Error == "" {
		t.Errorf("a problem of this machine must be shown but not count as downtime: %+v", u)
	}
	if err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	var results, hours int
	s.db.QueryRow(`SELECT (SELECT count(*) FROM results), (SELECT count(DISTINCT hour) FROM hourly)`).Scan(&results, &hours)
	if results != 10 || hours < 2 || hours > 3 { // 8 days old: only its summary is kept
		t.Errorf("after pruning: %d results, %d hours", results, hours)
	}
}

// Checks must not wait for somebody who looks at the dashboard.
func TestReadingDoesNotHoldUpResults(t *testing.T) {
	s := open(t)
	pk, err := s.Register("acme", "shop")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	for i := range 10 {
		if err := s.AddResult(pk, probe.Result{At: at.Add(time.Duration(i) * time.Millisecond)}); err != nil {
			t.Fatal(err)
		}
	}
	var busy []*sql.Rows
	for range 2 { // every connection for reading is in the middle of something
		rows, err := s.read.Query(`SELECT at FROM results`)
		if err != nil {
			t.Fatal(err)
		}
		rows.Next()
		busy = append(busy, rows)
	}
	done := make(chan error, 1)
	go func() { done <- s.AddResult(pk, probe.Result{At: at.Add(time.Second)}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("saving a result waits for readers")
	}
	for _, rows := range busy {
		rows.Close()
	}
	if _, err := s.read.Exec(`DELETE FROM results`); err == nil {
		t.Error("connections for reading can write")
	}
}
