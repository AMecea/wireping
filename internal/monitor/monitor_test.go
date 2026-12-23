package monitor

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wireping/internal/config"
	"wireping/internal/notify"
	"wireping/internal/probe"
	"wireping/internal/state"
	"wireping/internal/store"
)

func load(t *testing.T, checks string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(`
organizations:
  - id: acme
    allow_private: [127.0.0.0/8]
    secrets: {k: hidden1}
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

// harness feeds results straight to the runners of some nodes and lists the
// alerts the leader queues.
type harness struct {
	t     *testing.T
	cfg   *config.Config
	state *state.State
	nodes []*runner
	now   time.Time
	n     uint64
}

func newHarness(t *testing.T, check string, nodes int) *harness {
	h := &harness{t: t, cfg: load(t, check), state: state.New(), nodes: make([]*runner, nodes), now: time.Now()}
	for i := range h.nodes {
		h.restart(i)
	}
	return h
}

func (h *harness) restart(node int) {
	s := NewScheduler(fmt.Sprint("node", node+1), nil)
	s.alone = len(h.nodes) == 1
	o := h.cfg.Organizations[0]
	h.nodes[node] = newRunner(s, o, o.Checks[0])
}

func (h *harness) handle(res probe.Result) bool { return h.nodes[0].handle(res) }

// judge lets the leader look at the votes. Nodes that are nil are dead.
func (h *harness) judge() {
	h.t.Helper()
	var reports []Report
	for _, r := range h.nodes {
		if r != nil {
			rep := Report{Node: r.node}
			for _, v := range r.votes {
				rep.Votes = append(rep.Votes, v)
			}
			reports = append(reports, rep)
		}
	}
	for _, c := range Judge(h.now, "node1", h.cfg, h.state, reports) {
		h.apply(c)
	}
}

func (h *harness) apply(c *state.Command) state.Result {
	h.t.Helper()
	h.n++
	c.At = h.now
	res := h.state.Apply(h.n, c)
	if res.Error != "" {
		h.t.Fatal(res.Error)
	}
	return res
}

func (h *harness) expect(step string, want ...string) {
	h.t.Helper()
	h.judge()
	h.judge() // looking again must not add anything
	var got []string
	for {
		notes := h.apply(&state.Command{Op: state.OpClaim, Limit: 100}).Notes
		if len(notes) == 0 {
			break
		}
		for _, n := range notes {
			var m notify.Message
			json.Unmarshal(n.Payload, &m)
			got = append(got, n.Destination+": "+m.Title)
			h.apply(&state.Command{Op: state.OpSent, NoteID: n.ID})
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		h.t.Fatalf("%s: got %q, want %q", step, got, want)
	}
}

func TestFailuresAreConfirmed(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', retries: 2}", 1)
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
	h := newHarness(t, "{name: Shop, url: 'https://shop.example', retries: 0}", 1)
	expired := &probe.CertInfo{Fingerprint: "a", NotAfter: time.Now().Add(-time.Hour)}
	h.handle(probe.Result{At: time.Now(), Failure: probe.BadCert, Error: "certificate expired", Cert: expired})
	h.expect("invalid", "ops: Shop has an invalid certificate", "oncall: Shop has an invalid certificate")
	h.handle(probe.Result{At: time.Now(), Cert: &probe.CertInfo{Fingerprint: "b", NotAfter: time.Now().Add(90 * day)}})
	h.expect("fixed", "ops: Shop has a valid certificate again", "oncall: Shop has a valid certificate again")
}

func TestSlowGoesToSlackOnly(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', expect: {max_response_time: 1s}}", 1)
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
	h := newHarness(t, "{name: Shop, url: 'https://shop.example'}", 1)
	ends := map[string]time.Time{}
	see := func(fingerprint string, days int) { // moves the clock to that many days before the end
		left := time.Duration(days)*day + time.Hour
		if ends[fingerprint].IsZero() {
			ends[fingerprint] = h.now.Add(left)
		}
		h.now = ends[fingerprint].Add(-left)
		h.handle(probe.Result{At: h.now, Cert: &probe.CertInfo{Fingerprint: fingerprint, NotAfter: ends[fingerprint]}})
		h.judge()
	}
	title := func(days int) string { return fmt.Sprintf("Shop: certificate expires in %d days", days) }
	see("a", 31)
	h.expect("31 days")
	see("a", 29)
	see("a", 28)
	h.expect("30 day warning, once", "ops: "+title(29))
	h.restart(0)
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
	see("c", 6)
	see("c", 6)
	h.expect("next certificate, already short", "ops: "+title(6), "oncall: "+title(6))
}

func TestRemovedAndPausedChecks(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', retries: 0, tags: [web]}", 1)
	h.handle(probe.Result{At: time.Now(), Failure: probe.Down, Error: "x"})
	h.expect("outage", "ops: Shop is down", "oncall: Shop is down")

	o := h.cfg.Organizations[0]
	o.PausedTags = []string{"web"}
	h.handle(probe.Result{At: time.Now()})
	h.expect("paused")

	o.Checks = nil
	h.expect("removed", "ops: shop is no longer monitored", "oncall: shop is no longer monitored")
}

// pattern has one letter per node: b sees a failure, g is fine, d is dead, - has not checked yet.
func TestMajorityDecides(t *testing.T) {
	down := []string{"ops: Shop is down", "oncall: Shop is down"}
	up := []string{"ops: Shop is up again", "oncall: Shop is up again"}
	for _, tc := range []struct {
		pattern string
		change  string // down, up or nothing
	}{
		{"b", "down"}, {"bb", "down"}, {"bbg", "down"}, {"bbd", "down"}, {"bb-", "down"}, {"bbbgg", "down"}, {"bdd", "down"},
		{"bg", ""}, {"bgg", ""}, {"b--", ""}, {"bgd", ""}, {"bbggd", ""}, {"---", ""}, {"ddd", ""},
	} {
		h := newHarness(t, "{name: Shop, url: 'http://shop.example', retries: 0}", len(tc.pattern))
		cast := func(good, bad rune) {
			for i, l := range tc.pattern {
				switch l {
				case bad:
					h.nodes[i].handle(probe.Result{At: h.now, Failure: probe.Down, Error: "refused"})
				case good:
					h.nodes[i].handle(probe.Result{At: h.now})
				case 'd':
					h.nodes[i] = nil
				}
			}
		}
		cast('g', 'b')
		if tc.change == "" {
			h.expect(tc.pattern)
			continue
		}
		h.expect(tc.pattern, down...)
		// The same majority is needed to end it.
		for i := range h.nodes {
			if h.nodes[i] != nil {
				h.nodes[i].votes = map[string]Vote{}
			}
		}
		h.expect("no votes, for example after a leader change")
		cast('b', 'g')
		h.expect(tc.pattern+" turned around", up...)
	}
}

// A node that is not allowed to ping knows nothing about the target.
func TestNodeThatCannotCheckHasNoVote(t *testing.T) {
	down := probe.Result{At: time.Now(), Failure: probe.Down, Error: "no answer"}
	up := probe.Result{At: time.Now()}
	unable := probe.Result{At: time.Now(), Failure: probe.Unable, Error: "this machine cannot ping"}
	const check = "{name: Router, type: icmp, address: router.example, retries: 0}"

	h := newHarness(t, check, 1)
	for range 5 {
		if h.handle(unable) {
			t.Fatal("trying again soon does not help")
		}
	}
	h.expect("it cannot check")
	h.handle(down)
	h.expect("outage", "ops: Router is down", "oncall: Router is down")
	h.handle(unable)
	h.expect("not known to be over")
	h.handle(up)
	h.expect("recovery", "ops: Router is up again", "oncall: Router is up again")

	h = newHarness(t, check, 3)
	h.nodes[0].handle(down)
	h.expect("one of three")
	h.nodes[0].handle(unable)
	h.nodes[1].handle(down)
	h.nodes[2].handle(up)
	h.expect("the first one's old vote does not count any more")
	h.nodes[2].handle(down)
	h.expect("both others see it", "ops: Router is down", "oncall: Router is down")
}

func TestVotesForAnOldDefinitionDoNotCount(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'http://shop.example', retries: 0}", 3)
	for _, n := range h.nodes {
		n.handle(probe.Result{At: h.now, Failure: probe.Down, Error: "refused"})
	}
	h.cfg = load(t, "{name: Shop, url: 'http://new.example', retries: 0}")
	h.expect("the address was corrected")
}

func TestOneNodeSeesTheOldCertificate(t *testing.T) {
	h := newHarness(t, "{name: Shop, url: 'https://shop.example'}", 3)
	see := func(node int, fingerprint string, days int) {
		h.nodes[node].handle(probe.Result{At: h.now, Cert: &probe.CertInfo{Fingerprint: fingerprint, NotAfter: h.now.Add(time.Duration(days)*day + time.Hour)}})
	}
	see(0, "new", 90)
	see(1, "new", 90)
	see(2, "old", 5)
	h.expect("one server was forgotten", "ops: Shop: certificate expires in 5 days", "oncall: Shop: certificate expires in 5 days")
	h.nodes[2] = nil
	h.expect("everyone left has seen only the new one", "ops: Shop: certificate was renewed", "oncall: Shop: certificate was renewed")
}

// The whole way from the setting to the alert, for the checks without HTTP.
func TestAlertsForEveryProtocol(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() { // gives the payload back
		buf := make([]byte, 100)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(buf[:n], from)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			io.CopyN(c, c, 11)
			c.Close()
		}
	}()
	for _, check := range []string{
		"type: udp, address: '" + udp.LocalAddr().String() + "', send: 'key=${secret:k}'",
		"type: tcp, address: '" + tcp.Addr().String() + "', send: 'key=${secret:k}'",
	} {
		h := &harness{t: t, state: state.New(), nodes: make([]*runner, 1), now: time.Now()}
		see := func(reply, limit string) state.Incident {
			t.Helper()
			h.cfg = load(t, "{name: Echo, retries: 0, "+check+", expect: {reply_contains: "+reply+", max_response_time: "+limit+"}}")
			h.restart(0)
			o := h.cfg.Organizations[0]
			for range confirmations {
				h.handle(probe.New(o.Checks[0], o.AllowPrivate, o.Hides().Clean).Run(t.Context()))
			}
			h.judge()
			for _, i := range h.state.Incidents {
				if i.Open() {
					return i
				}
			}
			return state.Incident{}
		}
		if i := see("key", "10s"); i.ID != "" {
			t.Errorf("%s: %+v", check, i)
		}
		if i := see("key", "1ns"); i.Kind != KindSlow {
			t.Errorf("%s: %+v, want slow", check, i)
		}
		h.state = state.New()
		i := see("other", "10s")
		if i.Kind != KindDown || !strings.Contains(i.Reason, `reply of 11 bytes does not contain "other"`) {
			t.Errorf("%s: %+v, want down", check, i)
		}
		all, _ := json.Marshal(h.state)
		for _, n := range h.state.Notes {
			all = append(all, n.Payload...)
		}
		if len(h.state.Notes) != 2 || strings.Contains(string(all), "hidden1") {
			t.Errorf("%d alerts, or the secret is in them: %s", len(h.state.Notes), all)
		}
	}
}

func TestSchedulerFollowsTheConfiguration(t *testing.T) {
	var hits [3]atomic.Int64
	site := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { hits[r.URL.Path[1]-'0'].Add(1) }))
	defer site.Close()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewScheduler("n", st)
	defer s.Stop()
	check := func(id, path string) string {
		return fmt.Sprintf("{name: %s, url: '%s/%s'}", id, site.URL, path)
	}
	fast := func(checks ...string) *config.Config {
		cfg := load(t, strings.Join(checks, ", "))
		for _, c := range cfg.Organizations[0].Checks {
			c.Interval = 20 * time.Millisecond
		}
		return cfg
	}
	voters := func() (ids []string) {
		for _, v := range s.Votes() {
			if v.Kind == KindDown {
				ids = append(ids, v.Check)
			}
		}
		slices.Sort(ids)
		return ids
	}
	settle := func(want ...string) {
		t.Helper()
		for range 200 {
			if slices.Equal(voters(), want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("votes for %q, want %q", voters(), want)
	}
	s.Apply(fast(check("a", "0"), check("b", "1")), 1)
	settle("a", "b")
	kept := s.runners[checkID{"acme", "a"}]
	s.Apply(fast(check("a", "0"), check("b", "2"), check("c", "0")), 1)
	settle("a", "b", "c")
	if s.runners[checkID{"acme", "a"}] != kept {
		t.Error("an unchanged check was restarted")
	}
	before := hits[1].Load()
	time.Sleep(100 * time.Millisecond)
	if hits[1].Load() > before+1 || hits[2].Load() == 0 {
		t.Error("the changed check still uses its old address")
	}
	s.Apply(fast(check("c", "0")), 1)
	settle("c")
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
