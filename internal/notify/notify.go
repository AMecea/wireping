// Package notify delivers queued notifications to Slack and PagerDuty.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"uptimed/internal/config"
	"uptimed/internal/store"
)

// Message is what a notification says, independent of where it goes.
type Message struct {
	IncidentID string    `json:"incident_id"`
	Resolved   bool      `json:"resolved"`
	Severity   string    `json:"severity"` // critical, error or warning
	Title      string    `json:"title"`
	Fields     []Field   `json:"fields"`
	At         time.Time `json:"at"`
	Node       string    `json:"node"`
}

type Field struct{ Name, Value string }

const (
	parallel = 8
	giveUp   = 24 * time.Hour
)

var pagerDutyURL = map[string]string{
	"":   "https://events.pagerduty.com/v2/enqueue",
	"us": "https://events.pagerduty.com/v2/enqueue",
	"eu": "https://events.eu.pagerduty.com/v2/enqueue",
}

type Sender struct {
	cfg    *config.Config
	store  *store.Store
	client *http.Client
	wake   chan struct{}
}

func New(cfg *config.Config, s *store.Store) *Sender {
	return &Sender{cfg: cfg, store: s, wake: make(chan struct{}, 1), client: &http.Client{
		Timeout: store.ClaimTime / 3, // must end well before the claim does
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// SetTransport replaces the network connection, for tests.
func (s *Sender) SetTransport(t http.RoundTripper) { s.client.Transport = t }

// Wake asks for queued notifications to be sent now.
func (s *Sender) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run sends notifications until ctx ends, then waits for those in progress.
func (s *Sender) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, parallel)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		free := parallel - len(slots)
		var due []store.Notification
		if free > 0 {
			var err error
			if due, err = s.store.Claim(time.Now(), free); err != nil {
				slog.Error("cannot read notifications", "error", err)
			}
		}
		for _, n := range due {
			slots <- struct{}{}
			wg.Go(func() {
				s.deliver(n)
				<-slots
				s.Wake() // a later message of the same incident may be waiting
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.wake:
		}
	}
}

func (s *Sender) deliver(n store.Notification) {
	log := slog.With("org", n.Org, "destination", n.Destination, "incident", n.IncidentID)
	var dest *config.Destination
	if o := s.cfg.Org(n.Org); o != nil {
		dest = o.Destination(n.Destination)
	}
	var err error
	if dest == nil {
		err = &permanent{"destination is no longer configured"}
	} else {
		err = s.send(dest, n.Payload)
	}

	now := time.Now()
	var perm *permanent
	var after *retryAfter
	switch {
	case err == nil:
		log.Info("notification sent")
		err = s.store.MarkSent(n.ID, now)
	case errors.As(err, &perm) || now.Sub(n.Created) > giveUp:
		log.Error("notification failed", "error", err)
		err = s.store.MarkFailed(n.ID, now, err.Error())
	default:
		wait := min(5*time.Second<<min(n.Attempts-1, 6), 5*time.Minute)
		if errors.As(err, &after) {
			wait = max(wait, after.wait)
		}
		log.Warn("notification delayed", "error", err, "retry_in", wait)
		err = s.store.RetryAt(n.ID, now.Add(wait), err.Error())
	}
	if err != nil {
		log.Error("cannot save notification state", "error", err)
	}
}

type permanent struct{ reason string }

func (e *permanent) Error() string { return e.reason }

type retryAfter struct {
	reason string
	wait   time.Duration
}

func (e *retryAfter) Error() string { return e.reason }

func (s *Sender) send(d *config.Destination, payload []byte) error {
	var m Message
	if err := json.Unmarshal(payload, &m); err != nil {
		return &permanent{err.Error()}
	}
	if d.Type == config.DestSlack {
		return s.post(d.URL, slackBody(&m))
	}
	return s.post(pagerDutyURL[d.Region], pagerDutyBody(&m, d.RoutingKey))
}

func (s *Sender) post(to string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return &permanent{err.Error()}
	}
	res, err := s.client.Post(to, "application/json", bytes.NewReader(b))
	if err != nil {
		// url.Error prints the address, and a Slack address is a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer res.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(res.Body, 200))
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	reason := fmt.Sprintf("status %d: %s", res.StatusCode, strings.ToValidUTF8(string(reply), "?"))
	switch {
	case res.StatusCode == http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		return &retryAfter{reason, time.Duration(min(max(seconds, 0), 3600)) * time.Second}
	case res.StatusCode >= 500 || res.StatusCode == http.StatusRequestTimeout:
		return errors.New(reason)
	}
	return &permanent{reason}
}

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func slackBody(m *Message) any {
	icon, color := ":red_circle:", "#d0021b"
	switch {
	case m.Resolved:
		icon, color = ":large_green_circle:", "#2e8540"
	case m.Severity == "warning":
		icon, color = ":large_yellow_circle:", "#e6a700"
	}
	var lines []string
	for _, f := range m.Fields {
		lines = append(lines, "*"+f.Name+":* "+slackEscape.Replace(f.Value))
	}
	return map[string]any{
		"text":         icon + " *" + slackEscape.Replace(m.Title) + "*",
		"unfurl_links": false,
		"attachments": []any{map[string]any{
			"color": color, "text": strings.Join(lines, "\n"), "mrkdwn_in": []string{"text"}, "ts": m.At.Unix(),
		}},
	}
}

func pagerDutyBody(m *Message, key string) any {
	event := map[string]any{"routing_key": key, "event_action": "trigger", "dedup_key": "uptimed-" + m.IncidentID}
	if m.Resolved {
		event["event_action"] = "resolve"
		return event
	}
	details := map[string]string{}
	for _, f := range m.Fields {
		details[f.Name] = f.Value
	}
	title := m.Title
	if len(title) > 1000 {
		title = strings.ToValidUTF8(title[:1000], "")
	}
	event["payload"] = map[string]any{
		"summary": title, "source": m.Node, "severity": m.Severity,
		"timestamp": m.At.UTC().Format(time.RFC3339), "custom_details": details,
	}
	return event
}
