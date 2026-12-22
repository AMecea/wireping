package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uptimed/internal/config"
	"uptimed/internal/notify"
	"uptimed/internal/probe"
	"uptimed/internal/store"
)

func load(t *testing.T, checks string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(`
organizations:
  - id: acme
    allow_private: [127.0.0.0/8]
    destinations:
      - {name: ops, type: slack, url: "https://hooks.slack.com/services/x"}
      - {name: oncall, type: pagerduty, routing_key: key}
    alerts: [ops, oncall]
    checks: [` + checks + `]
`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// inbox stands in for Slack and PagerDuty.
type inbox struct {
	mu   sync.Mutex
	got  []string
	seen map[string]string // PagerDuty dedup_key by action
}

func (b *inbox) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	var m struct {
		Text   string
		Action string `json:"event_action"`
		Dedup  string `json:"dedup_key"`
	}
	json.Unmarshal(raw, &m)
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.URL.Host == "hooks.slack.com" {
		b.got = append(b.got, "slack "+m.Text)
	} else {
		b.got = append(b.got, "pagerduty "+m.Action)
		b.seen[m.Action] = m.Dedup
	}
	return &http.Response{StatusCode: 202, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

func (b *inbox) list() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := slices.Clone(b.got)
	slices.Sort(out)
	return out
}

func (b *inbox) wait(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	for range 300 {
		if len(b.list()) >= len(want) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // time for any repeat to show up
	if got := b.list(); !slices.Equal(got, want) {
		t.Fatalf("alerts:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func start(t *testing.T, cfg *config.Config, dir string, box *inbox) (stop func()) {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	sender := notify.New(cfg, st)
	sender.SetTransport(box)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { sender.Run(ctx) })
	wg.Go(func() {
		if err := New(cfg, st, sender).Run(ctx); err != nil {
			t.Error(err)
		}
	})
	return func() { cancel(); wg.Wait(); st.Close() }
}

// The acceptance test for this phase: one alert and one recovery per outage in
// each channel, even if the program restarts during the outage.
func TestOneAlertPerOutage(t *testing.T) {
	var down atomic.Bool
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(500)
		}
	}))
	defer site.Close()
	cfg := load(t, "{name: Shop, url: '"+site.URL+"'}")
	c := cfg.Organizations[0].Checks[0]
	c.Interval, c.RetryDelay = 20*time.Millisecond, 5*time.Millisecond
	dir, box := t.TempDir(), &inbox{seen: map[string]string{}}

	stop := start(t, cfg, dir, box)
	box.wait(t)
	down.Store(true)
	first := []string{"slack :red_circle: *Shop is down*", "pagerduty trigger"}
	box.wait(t, first...)
	stop()

	stop = start(t, cfg, dir, box)
	box.wait(t, first...) // still down after a restart: nothing new
	down.Store(false)
	both := append(first, "slack :large_green_circle: *Shop is up again*", "pagerduty resolve")
	box.wait(t, both...)
	if box.seen["trigger"] == "" || box.seen["trigger"] != box.seen["resolve"] {
		t.Errorf("PagerDuty cannot match the recovery to the alert: %v", box.seen)
	}
	down.Store(true)
	box.wait(t, append(both, first...)...) // a new outage alerts again
	stop()
}

// harness feeds results straight to a runner and lists the alerts they queue.
type harness struct {
	t     *testing.T
	store *store.Store
	cfg   *config.Config
	*runner
}

func newHarness(t *testing.T, check string) *harness {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := &harness{t: t, store: st, cfg: load(t, check)}
	h.restart()
	return h
}

func (h *harness) restart() {
	h.t.Helper()
	runners, err := New(h.cfg, h.store, notify.New(h.cfg, h.store)).prepare()
	if err != nil {
		h.t.Fatal(err)
	}
	h.runner = nil
	if len(runners) > 0 {
		h.runner = runners[0]
	}
}

func (h *harness) expect(step string, want ...string) {
	h.t.Helper()
	var got []string
	for {
		notes, err := h.store.Claim(time.Now().Add(time.Hour), 100)
		if err != nil {
			h.t.Fatal(err)
		}
		if len(notes) == 0 {
			break
		}
		for _, n := range notes {
			var m notify.Message
			json.Unmarshal(n.Payload, &m)
			got = append(got, n.Destination+": "+m.Title)
			h.store.MarkSent(n.ID, time.Now())
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		h.t.Fatalf("%s: got %q, want %q", step, got, want)
	}
}

func TestFailuresAreConfirmed(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', retries: 2}")
	bad := probe.Result{At: time.Now(), Failure: probe.Down, Error: "connection refused"}
	good := probe.Result{At: time.Now()}
	for range 3 { // two failures in a row, three times
		for range 2 {
			if !h.handle(bad) {
				t.Fatal("an unconfirmed failure must be checked again soon")
			}
		}
		h.handle(good)
	}
	h.expect("short failures")
	h.handle(bad)
	h.handle(bad)
	if h.handle(bad) {
		t.Error("a confirmed outage must go back to the normal interval")
	}
	h.expect("outage", "ops: Shop is down", "oncall: Shop is down")
}

func TestInvalidCertificateIsNotAnOutage(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'https://shop.example', retries: 0}")
	expired := &probe.CertInfo{Fingerprint: "a", NotAfter: time.Now().Add(-time.Hour)}
	h.handle(probe.Result{At: time.Now(), Failure: probe.BadCert, Error: "certificate expired", Cert: expired})
	h.expect("invalid", "ops: Shop has an invalid certificate", "oncall: Shop has an invalid certificate")
	h.handle(probe.Result{At: time.Now(), Cert: &probe.CertInfo{Fingerprint: "b", NotAfter: time.Now().Add(90 * day)}})
	h.expect("fixed", "ops: Shop has a valid certificate again", "oncall: Shop has a valid certificate again")
}

func TestSlowGoesToSlackOnly(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', expect: {max_response_time: 1s}}")
	slow := probe.Result{At: time.Now(), Slow: true, Timing: probe.Timing{Total: 2 * time.Second}}
	h.handle(slow)
	h.handle(slow)
	h.expect("twice")
	h.handle(slow)
	h.expect("three times", "ops: Shop is slow")
	for range 3 {
		h.handle(probe.Result{At: time.Now()})
	}
	h.expect("recovered", "ops: Shop is back to normal speed")
}

func TestCertificateExpiryWarnings(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'https://shop.example'}")
	now := time.Now()
	see := func(fingerprint string, days int) {
		h.handle(probe.Result{At: now, Cert: &probe.CertInfo{Fingerprint: fingerprint, NotAfter: now.Add(time.Duration(days)*day + time.Hour)}})
	}
	title := func(days int) string { return fmt.Sprintf("Shop: certificate expires in %d days", days) }
	see("a", 31)
	h.expect("31 days")
	see("a", 29)
	see("a", 28)
	h.expect("30 day warning, once", "ops: "+title(29))
	h.restart()
	see("a", 27)
	h.expect("not repeated after a restart")
	see("a", 14)
	h.expect("14 day warning", "ops: "+title(14))
	see("a", 5)
	h.expect("7 day warning goes to both", "ops: "+title(5), "oncall: "+title(5))
	see("a", 3)
	h.expect("3 day warning", "ops: "+title(3), "oncall: "+title(3))
	see("b", 90)
	see("a", 3) // a server behind the load balancer still has the old one
	see("b", 90)
	see("b", 90)
	h.expect("partly renewed")
	see("b", 90)
	h.expect("renewed", "ops: Shop: certificate was renewed", "oncall: Shop: certificate was renewed")
	see("a", 3)
	h.expect("the old certificate again, already warned about")
	see("c", 6)
	h.expect("next certificate, already short", "ops: "+title(6), "oncall: "+title(6))
}

func TestRemovedAndPausedChecks(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', retries: 0, tags: [web]}")
	h.handle(probe.Result{At: time.Now(), Failure: probe.Down, Error: "x"})
	h.expect("outage", "ops: Shop is down", "oncall: Shop is down")

	o := h.cfg.Organizations[0]
	o.PausedTags = []string{"web"}
	h.restart()
	if h.runner != nil {
		t.Error("a paused check is still running")
	}
	h.expect("paused")

	o.Checks = nil
	h.restart()
	h.expect("removed", "ops: shop is no longer monitored", "oncall: shop is no longer monitored")
}

func TestSchedule(t *testing.T) {
	var early, late int
	for i := range 200 {
		o := offset(fmt.Sprint("acme/check-", i), 30*time.Second)
		if o < 0 || o >= 30*time.Second {
			t.Fatalf("offset %s is outside the interval", o)
		}
		if o < 10*time.Second {
			early++
		} else if o >= 20*time.Second {
			late++
		}
	}
	if early < 40 || late < 40 {
		t.Errorf("checks are not spread out: %d early, %d late of 200", early, late)
	}
	base := time.Now()
	for after, want := range map[time.Duration]time.Duration{0: 30, 29 * time.Second: 30, 30 * time.Second: 60, 95 * time.Second: 120} {
		if got := nextRun(base, 30*time.Second, base.Add(after)).Sub(base); got != want*time.Second {
			t.Errorf("after %s the next run is at %s, want %ds", after, got, want)
		}
	}
}
