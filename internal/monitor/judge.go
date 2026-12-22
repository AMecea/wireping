package monitor

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"wireping/internal/config"
	"wireping/internal/notify"
	"wireping/internal/probe"
	"wireping/internal/state"
)

const (
	urgentDays = 7 // certificate warnings from here on also go to PagerDuty
	day        = 24 * time.Hour
)

// Report is everything one live node votes for.
type Report struct {
	Node  string // name
	Votes []Vote
}

type judge struct {
	now     time.Time
	node    string // name of the leader
	reports []Report
	out     []*state.Command
}

// Judge compares the votes of all live nodes with the open incidents and
// returns the changes to make. A problem starts, and ends, when more than half
// of the live nodes say so. Without a majority nothing changes.
func Judge(now time.Time, node string, cfg *config.Config, st *state.State, reports []Report) []*state.Command {
	j := &judge{now: now, node: node, reports: reports}
	type key struct{ org, check, kind string }
	open := map[key]*state.Incident{}
	for _, i := range st.Incidents {
		if i.Open() && i.Org != config.PlatformOrg {
			open[key{i.Org, i.Check, i.Kind}] = &i
		}
	}
	for _, o := range cfg.Organizations {
		for _, c := range o.Checks {
			if !o.PausedCheck(c) {
				for _, kind := range []string{kindDown, kindCert, kindSlow} {
					j.problem(o, c, kind, open[key{o.ID, c.ID, kind}])
				}
				j.expiry(o, c, open[key{o.ID, c.ID, kindExpiry}])
			}
			for _, kind := range []string{kindDown, kindCert, kindSlow, kindExpiry} {
				delete(open, key{o.ID, c.ID, kind})
			}
		}
	}
	for _, i := range open {
		j.resolve(i, i.Check+" is no longer monitored", notify.Field{Name: "Last problem", Value: i.Reason})
	}
	return j.out
}

// votes returns the votes about the current definition of a check, and who cast them.
func (j *judge) votes(o *config.Org, c *config.Check, kind string) (votes []Vote, names []string) {
	for _, r := range j.reports {
		for _, v := range r.Votes {
			if v.Kind == kind && v.Org == o.ID && v.Check == c.ID && v.Rev == c.Rev {
				votes, names = append(votes, v), append(names, r.Node)
			}
		}
	}
	return votes, names
}

func (j *judge) problem(o *config.Org, c *config.Check, kind string, i *state.Incident) {
	votes, names := j.votes(o, c, kind)
	var first *Vote
	var seenBy []string
	for n, v := range votes {
		if v.Bad {
			seenBy = append(seenBy, names[n])
			if first == nil || v.Since.Before(first.Since) {
				first = &v
			}
		}
	}
	bad, good := len(seenBy), len(votes)-len(seenBy)
	switch {
	case i == nil && bad*2 > len(j.reports):
		i := &state.Incident{Kind: kind, Opened: first.Since, Reason: first.Reason}
		var more []notify.Field
		if len(j.reports) > 1 {
			more = append(more, notify.Field{Name: "Seen from", Value: fmt.Sprintf("%s (%d of %d nodes)", strings.Join(seenBy, ", "), bad, len(j.reports))})
		}
		j.open(o, c, i, nil, more...)
	case i != nil && good*2 > len(j.reports):
		title := map[string]string{
			kindDown: "%s is up again",
			kindCert: "%s has a valid certificate again",
			kindSlow: "%s is back to normal speed",
		}[kind]
		j.close(o, c, i, title)
	}
}

// expiry needs no majority: a certificate one node has seen does exist.
func (j *judge) expiry(o *config.Org, c *config.Check, i *state.Incident) {
	votes, _ := j.votes(o, c, kindExpiry)
	var cert *probe.CertInfo
	for _, v := range votes {
		if v.Cert != nil && (cert == nil || v.Cert.NotAfter.Before(cert.NotAfter)) {
			cert = v.Cert
		}
	}
	level := 0
	if cert != nil {
		left := int(cert.NotAfter.Sub(j.now) / day)
		for _, d := range c.Certificate.WarnDays { // smallest first
			if left <= d {
				level = d
				break
			}
		}
	}
	if i != nil && (level == 0 && len(votes) == len(j.reports) && len(votes) > 0 || level > 0 && cert.Fingerprint != i.Fingerprint) {
		j.close(o, c, i, "%s: certificate was renewed")
		i = nil
	}
	if level == 0 || !j.now.Before(cert.NotAfter) {
		return
	}
	reason := fmt.Sprintf("expires on %s, issued by %s", cert.NotAfter.UTC().Format("2 January 2006 15:04 UTC"), cert.Issuer)
	if i == nil {
		j.open(o, c, &state.Incident{Kind: kindExpiry, Opened: j.now, Reason: reason, Fingerprint: cert.Fingerprint, Level: level}, cert)
	} else if level < i.Level {
		worse := *i
		worse.Level, worse.Reason = level, reason
		j.open(o, c, &worse, cert)
	}
}

// open starts an incident, or raises the level of an open one.
func (j *judge) open(o *config.Org, c *config.Check, i *state.Incident, cert *probe.CertInfo, more ...notify.Field) {
	i.Org, i.Check = o.ID, c.ID
	if i.ID == "" {
		i.ID = strings.ToLower(rand.Text())
	}
	m := notify.Message{Severity: "critical", Title: c.Name + " is down"}
	switch i.Kind {
	case kindCert:
		m.Title = c.Name + " has an invalid certificate"
	case kindSlow:
		m.Severity, m.Title = "warning", c.Name+" is slow"
	case kindExpiry:
		left := int(cert.NotAfter.Sub(j.now) / day)
		m.Title = fmt.Sprintf("%s: certificate expires in %d days", c.Name, left)
		if left == 0 {
			m.Title = c.Name + ": certificate expires within a day"
		} else if left == 1 {
			m.Title = c.Name + ": certificate expires in 1 day"
		}
		m.Severity = "error"
		if i.Level > urgentDays {
			m.Severity = "warning"
		}
	}
	m.Fields = append([]notify.Field{
		{Name: "Reason", Value: i.Reason},
		{Name: "Since", Value: i.Opened.UTC().Format("2 January 2006 15:04:05 UTC")},
	}, append(more, about(o, c)...)...)
	payload := j.payload(i, m)
	var notes []state.Note
	for _, d := range o.AlertsFor(c) {
		if d.Type == config.DestPagerDuty && m.Severity == "warning" {
			continue // not worth waking somebody
		}
		key := i.ID + "/opened/" + d.Name
		if i.Kind == kindExpiry { // once per certificate and warning day
			key = fmt.Sprintf("%s/%s/%s/%d/%s", i.Org, i.Check, i.Fingerprint, i.Level, d.Name)
		}
		notes = append(notes, state.Note{Key: key, Org: o.ID, Incident: i.ID, Destination: d.Name, Payload: payload})
	}
	j.out = append(j.out, &state.Command{Op: state.OpIncident, Incident: i, Notes: notes})
}

func (j *judge) close(o *config.Org, c *config.Check, i *state.Incident, title string) {
	j.resolve(i, fmt.Sprintf(title, c.Name), append([]notify.Field{
		{Name: "Problem was", Value: i.Reason},
		{Name: "Lasted", Value: j.now.Sub(i.Opened).Round(time.Second).String()},
	}, about(o, c)...)...)
}

func (j *judge) resolve(i *state.Incident, title string, fields ...notify.Field) {
	j.out = append(j.out, &state.Command{Op: state.OpResolve, Incident: i,
		Payload: j.payload(i, notify.Message{Resolved: true, Title: title, Fields: fields})})
}

func (j *judge) payload(i *state.Incident, m notify.Message) []byte {
	m.IncidentID, m.Node, m.At = i.ID, j.node, j.now
	b, _ := json.Marshal(m) // plain strings and times cannot fail
	return b
}

func about(o *config.Org, c *config.Check) []notify.Field {
	out := []notify.Field{{Name: "Target", Value: c.Target()}, {Name: "Organization", Value: o.Name}}
	if len(c.Tags) > 0 {
		out = append(out, notify.Field{Name: "Tags", Value: strings.Join(c.Tags, ", ")})
	}
	return out
}
