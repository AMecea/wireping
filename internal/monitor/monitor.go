// Package monitor schedules checks and turns their results into incidents.
package monitor

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"sync"
	"time"

	"uptimed/internal/config"
	"uptimed/internal/notify"
	"uptimed/internal/probe"
	"uptimed/internal/store"
)

// Kinds of incident. A check can have one open incident of each.
const (
	kindDown   = "down"
	kindCert   = "certificate"
	kindExpiry = "certificate_expiry"
	kindSlow   = "slow"
)

const (
	parallel       = 20 // checks running at once, over all organizations
	parallelPerOrg = 10 // so that one organization's slow checks leave room for others
	confirmations  = 3  // for changes that are not urgent
	urgentDays     = 7  // certificate warnings from here on also go to PagerDuty
	day            = 24 * time.Hour
)

type Monitor struct {
	cfg    *config.Config
	store  *store.Store
	sender *notify.Sender
	slots  chan struct{}
}

func New(cfg *config.Config, s *store.Store, sender *notify.Sender) *Monitor {
	return &Monitor{cfg, s, sender, make(chan struct{}, parallel)}
}

// Run runs every check until ctx ends.
func (m *Monitor) Run(ctx context.Context) error {
	runners, err := m.prepare()
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	for _, r := range runners {
		wg.Go(func() { r.run(ctx) })
	}
	wg.Go(func() {
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for {
			if err := m.store.Prune(time.Now()); err != nil {
				slog.Error("cannot remove old data", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	})
	wg.Wait()
	return nil
}

// prepare builds a runner per active check and hands it the incidents left
// open by the previous run, so a restart does not repeat alerts.
func (m *Monitor) prepare() ([]*runner, error) {
	incidents, err := m.store.OpenIncidents()
	if err != nil {
		return nil, err
	}
	var runners []*runner
	configured := map[[2]string]bool{}
	for _, o := range m.cfg.Organizations {
		perOrg := parallelPerOrg
		if len(m.cfg.Organizations) == 1 {
			perOrg = parallel
		}
		orgSlots := make(chan struct{}, perOrg)
		for _, c := range o.Checks {
			configured[[2]string{o.ID, c.ID}] = true
			if o.PausedCheck(c) {
				slog.Info("check is paused", "org", o.ID, "check", c.ID)
				continue
			}
			if len(o.AlertsFor(c)) == 0 {
				slog.Warn("check has no alert destination", "org", o.ID, "check", c.ID)
			}
			pk, err := m.store.Register(o.ID, c.ID)
			if err != nil {
				return nil, err
			}
			r := &runner{
				Monitor: m, org: o, check: c, pk: pk, orgSlots: orgSlots, prober: probe.New(c, o.AllowPrivate),
				open: map[string]*store.Incident{}, bad: map[string]int{}, good: map[string]int{}, since: map[string]time.Time{},
			}
			for _, i := range incidents {
				if i.Org == o.ID && i.CheckID == c.ID {
					r.open[i.Kind] = i
				}
			}
			runners = append(runners, r)
		}
	}
	for _, i := range incidents {
		if configured[[2]string{i.Org, i.CheckID}] {
			continue
		}
		msg := notify.Message{Title: i.CheckID + " is no longer monitored", Fields: []notify.Field{{Name: "Last problem", Value: i.Reason}}}
		if err := m.resolve(i, msg, time.Now()); err != nil {
			return nil, err
		}
	}
	return runners, nil
}

func (m *Monitor) payload(i *store.Incident, msg notify.Message) []byte {
	msg.IncidentID, msg.Node = i.ID, m.cfg.Node
	b, _ := json.Marshal(msg) // plain strings and times cannot fail
	return b
}

func (m *Monitor) resolve(i *store.Incident, msg notify.Message, at time.Time) error {
	msg.Resolved, msg.At = true, at
	if err := m.store.ResolveIncident(i, at, m.payload(i, msg)); err != nil {
		return err
	}
	slog.Info("incident resolved", "org", i.Org, "check", i.CheckID, "kind", i.Kind, "incident", i.ID)
	m.sender.Wake()
	return nil
}

// runner runs one check and follows its state.
type runner struct {
	*Monitor
	org      *config.Org
	check    *config.Check
	pk       int64
	prober   *probe.Prober
	orgSlots chan struct{}

	open      map[string]*store.Incident // by kind
	bad, good map[string]int             // results in a row, by kind
	since     map[string]time.Time       // first bad result in a row, by kind
}

func (r *runner) run(ctx context.Context) {
	base := time.Now().Add(offset(r.org.ID+"/"+r.check.ID, r.check.Interval))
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

// finding is what one result says about one kind of incident. Kinds a result
// says nothing about keep their state.
type finding struct {
	kind   string
	bad    bool
	reason string
	cert   *probe.CertInfo // expiry only
	level  int             // expiry only
}

func (r *runner) findings(res probe.Result) (out []finding) {
	switch res.Failure {
	case probe.Down:
		out = append(out, finding{kind: kindDown, bad: true, reason: res.Error})
	case probe.BadCert:
		out = append(out, finding{kind: kindCert, bad: true, reason: res.Error})
	default:
		out = append(out, finding{kind: kindDown}, finding{kind: kindCert}, finding{kind: kindSlow, bad: res.Slow,
			reason: fmt.Sprintf("took %s, limit is %s", res.Timing.Total.Round(time.Millisecond), r.check.Expect.MaxResponseTime)})
	}
	switch {
	case res.Cert == nil && res.Failure == probe.OK:
		out = append(out, finding{kind: kindExpiry})
	case res.Cert != nil && res.At.Before(res.Cert.NotAfter): // an expired one is an invalid certificate instead
		f := finding{kind: kindExpiry, cert: res.Cert}
		left := int(res.Cert.NotAfter.Sub(res.At) / day)
		for _, d := range r.check.Certificate.WarnDays { // smallest first
			if left <= d {
				f.bad, f.level = true, d
				f.reason = fmt.Sprintf("expires on %s, issued by %s", res.Cert.NotAfter.UTC().Format("2 January 2006 15:04 UTC"), res.Cert.Issuer)
				break
			}
		}
		out = append(out, f)
	}
	return out
}

// handle updates incidents from a result. It returns true if a failure still
// has to be confirmed, so the check should run again soon.
func (r *runner) handle(res probe.Result) (confirm bool) {
	for _, f := range r.findings(res) {
		openAfter, closeAfter := confirmations, confirmations
		switch f.kind {
		case kindDown, kindCert:
			openAfter, closeAfter = *r.check.Retries+1, 1
		case kindExpiry:
			openAfter = 1
		}
		if !f.bad {
			r.bad[f.kind] = 0
			r.good[f.kind]++
			if i := r.open[f.kind]; i != nil && r.good[f.kind] >= closeAfter {
				r.close(i, res.At)
			}
			continue
		}
		r.good[f.kind] = 0
		if r.bad[f.kind]++; r.bad[f.kind] == 1 {
			r.since[f.kind] = res.At
		}
		i := r.open[f.kind]
		if i != nil && f.kind == kindExpiry {
			if i.Fingerprint != f.cert.Fingerprint { // renewed, but the new one also ends soon
				r.close(i, res.At)
				i = r.open[f.kind]
			} else if f.level < i.Level {
				worse := *i
				worse.Level, worse.Reason = f.level, f.reason
				r.save(&worse, f, res.At)
			}
		}
		if i == nil && r.bad[f.kind] >= openAfter {
			i = &store.Incident{ID: strings.ToLower(rand.Text()), Org: r.org.ID, CheckID: r.check.ID, Kind: f.kind,
				Opened: r.since[f.kind], Reason: f.reason, Level: f.level}
			if f.cert != nil {
				i.Fingerprint = f.cert.Fingerprint
			}
			r.save(i, f, res.At)
		} else if i == nil && (f.kind == kindDown || f.kind == kindCert) {
			confirm = true
		}
	}
	return confirm
}

// save stores an incident and queues its alerts. If that fails, the state does
// not change and the next result tries again.
func (r *runner) save(i *store.Incident, f finding, at time.Time) {
	msg := r.message(i, f, at)
	b := r.payload(i, msg)
	var notes []store.Notification
	for _, d := range r.org.AlertsFor(r.check) {
		if d.Type == config.DestPagerDuty && msg.Severity == "warning" {
			continue // not worth waking somebody
		}
		key := i.ID + "/opened/" + d.Name
		if i.Kind == kindExpiry { // once per certificate and warning day
			key = fmt.Sprintf("%s/%s/%s/%d/%s", i.Org, i.CheckID, i.Fingerprint, i.Level, d.Name)
		}
		notes = append(notes, store.Notification{Key: key, Destination: d.Name, Payload: b, Created: at})
	}
	log := slog.With("org", i.Org, "check", i.CheckID, "kind", i.Kind, "incident", i.ID)
	if err := r.store.SaveIncident(i, notes); err != nil {
		log.Error("cannot save incident, will try again", "error", err)
		return
	}
	log.Warn("incident opened", "reason", i.Reason)
	r.open[i.Kind] = i
	r.sender.Wake()
}

func (r *runner) close(i *store.Incident, at time.Time) {
	title := map[string]string{
		kindDown:   "%s is up again",
		kindCert:   "%s has a valid certificate again",
		kindExpiry: "%s: certificate was renewed",
		kindSlow:   "%s is back to normal speed",
	}[i.Kind]
	msg := notify.Message{Title: fmt.Sprintf(title, r.check.Name), Fields: r.fields(
		notify.Field{Name: "Problem was", Value: i.Reason},
		notify.Field{Name: "Lasted", Value: at.Sub(i.Opened).Round(time.Second).String()},
	)}
	if err := r.resolve(i, msg, at); err != nil {
		slog.Error("cannot save recovery, will try again", "org", i.Org, "check", i.CheckID, "error", err)
		return
	}
	delete(r.open, i.Kind)
}

func (r *runner) message(i *store.Incident, f finding, at time.Time) notify.Message {
	m := notify.Message{At: at, Severity: "critical", Title: r.check.Name + " is down"}
	switch i.Kind {
	case kindCert:
		m.Title = r.check.Name + " has an invalid certificate"
	case kindSlow:
		m.Severity, m.Title = "warning", r.check.Name+" is slow"
	case kindExpiry:
		left := int(f.cert.NotAfter.Sub(at) / day)
		m.Title = fmt.Sprintf("%s: certificate expires in %d days", r.check.Name, left)
		if left == 0 {
			m.Title = r.check.Name + ": certificate expires within a day"
		} else if left == 1 {
			m.Title = r.check.Name + ": certificate expires in 1 day"
		}
		m.Severity = "error"
		if i.Level > urgentDays {
			m.Severity = "warning"
		}
	}
	m.Fields = r.fields(
		notify.Field{Name: "Reason", Value: i.Reason},
		notify.Field{Name: "Since", Value: i.Opened.UTC().Format("2 January 2006 15:04:05 UTC")},
	)
	return m
}

func (r *runner) fields(first ...notify.Field) []notify.Field {
	out := append(first,
		notify.Field{Name: "Target", Value: r.check.Target()},
		notify.Field{Name: "Organization", Value: r.org.Name})
	if len(r.check.Tags) > 0 {
		out = append(out, notify.Field{Name: "Tags", Value: strings.Join(r.check.Tags, ", ")})
	}
	return out
}
