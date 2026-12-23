// Package notify delivers queued notifications to Slack, PagerDuty and Telegram.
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

	"wireping/internal/config"
	"wireping/internal/state"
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

// Queue is where messages come from. Claim and the outcome are saved by a
// majority of the nodes, so that another node can take over at any point.
type Queue interface {
	Claim(limit int) ([]state.Note, error)
	Finish(id int64, delivered bool) error
	Retry(id int64, at time.Time) error
	Org(id string) *config.Org
}

type Sender struct {
	queue  Queue
	claim  time.Duration
	client *http.Client
	wake   chan struct{}
}

// New makes a sender for messages that are claimed for the given time.
func New(q Queue, claim time.Duration) *Sender {
	return &Sender{queue: q, claim: claim, wake: make(chan struct{}, 1), client: &http.Client{
		Timeout: claim / 3, // must end well before the claim does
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
	tick := time.NewTicker(s.claim / 6)
	defer tick.Stop()
	for {
		free := parallel - len(slots)
		var due []state.Note
		if free > 0 {
			var err error
			if due, err = s.queue.Claim(free); err != nil {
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

func (s *Sender) deliver(n state.Note) {
	log := slog.With("org", n.Org, "destination", n.Destination, "incident", n.Incident)
	if time.Until(n.Claimed) < s.claim/2 {
		return // held up for so long that another node may be sending it by now
	}
	var dest *config.Destination
	if o := s.queue.Org(n.Org); o != nil {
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
		err = s.queue.Finish(n.ID, true)
	case errors.As(err, &perm) || now.Sub(n.Created) > giveUp:
		log.Error("notification failed", "error", err)
		err = s.queue.Finish(n.ID, false)
	default:
		wait := min(5*time.Second<<min(n.Attempts-1, 6), 5*time.Minute)
		if errors.As(err, &after) {
			wait = max(wait, after.wait)
		}
		log.Warn("notification delayed", "error", err, "retry_in", wait)
		err = s.queue.Retry(n.ID, now.Add(wait))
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

// moved means that a Telegram group has got a new ID, which happens when some
// of its settings change. The old one never works again.
type moved struct {
	reason string
	chat   int64
}

func (e *moved) Error() string { return e.reason }

func (s *Sender) send(d *config.Destination, payload []byte) error {
	var m Message
	if err := json.Unmarshal(payload, &m); err != nil {
		return &permanent{err.Error()}
	}
	switch d.Type {
	case config.DestSlack:
		return s.post(d.URL, slackBody(&m))
	case config.DestTelegram:
		to := "https://api.telegram.org/bot" + d.BotToken + "/sendMessage"
		err := s.post(to, telegramBody(&m, d.ChatID))
		var new *moved
		if errors.As(err, &new) {
			slog.Warn("a Telegram group has a new chat_id, change it in the configuration", "destination", d.Name, "chat_id", new.chat)
			err = s.post(to, telegramBody(&m, strconv.FormatInt(new.chat, 10)))
		}
		return err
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
		// url.Error prints the address, and those of Slack and Telegram are secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer res.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(res.Body, 1000))
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	var telegram struct {
		Parameters struct {
			RetryAfter int   `json:"retry_after"`
			NewChat    int64 `json:"migrate_to_chat_id"`
		}
	}
	json.Unmarshal(reply, &telegram) // the others do not answer like this
	reason := fmt.Sprintf("status %d: %s", res.StatusCode, strings.ToValidUTF8(string(reply[:min(len(reply), 200)]), "?"))
	switch {
	case telegram.Parameters.NewChat != 0:
		return &moved{reason, telegram.Parameters.NewChat}
	case res.StatusCode == http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		seconds = max(seconds, telegram.Parameters.RetryAfter)
		return &retryAfter{reason, time.Duration(min(max(seconds, 0), 3600)) * time.Second}
	case res.StatusCode >= 500 || res.StatusCode == http.StatusRequestTimeout:
		return errors.New(reason)
	}
	return &permanent{reason}
}

// escape is what Slack and the HTML of Telegram need.
var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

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
		lines = append(lines, "*"+f.Name+":* "+escape.Replace(f.Value))
	}
	return map[string]any{
		"text":         icon + " *" + escape.Replace(m.Title) + "*",
		"unfurl_links": false,
		"attachments": []any{map[string]any{
			"color": color, "text": strings.Join(lines, "\n"), "mrkdwn_in": []string{"text"}, "ts": m.At.Unix(),
		}},
	}
}

func telegramBody(m *Message, chat string) any {
	icon := "🔴"
	switch {
	case m.Resolved:
		icon = "🟢"
	case m.Severity == "warning":
		icon = "🟡"
	}
	left := 3000 // bytes of values: Telegram refuses more than 4096 characters
	cut := func(s string, most int) string {
		// Otherwise the answer of a watched site could call people by their @name.
		s = strings.ReplaceAll(s, "@", "@\u2060")
		if most = min(most, left); len(s) > most {
			s = strings.ToValidUTF8(s[:most], "") + "…"
		}
		left -= min(len(s), left)
		return escape.Replace(s)
	}
	text := icon + " <b>" + cut(m.Title, 500) + "</b>"
	for _, f := range m.Fields {
		text += "\n<b>" + f.Name + ":</b> " + cut(f.Value, 1000)
	}
	return map[string]any{"chat_id": chat, "text": text, "parse_mode": "HTML", "link_preview_options": map[string]bool{"is_disabled": true}}
}

func pagerDutyBody(m *Message, key string) any {
	event := map[string]any{"routing_key": key, "event_action": "trigger", "dedup_key": "wireping-" + m.IncidentID}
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
