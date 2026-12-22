package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"wireping/internal/config"
	"wireping/internal/state"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(code int, header ...string) transport {
	return func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		if len(header) == 2 {
			h.Set(header[0], header[1])
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader("no")), Request: r}, nil
	}
}

const claim = 30 * time.Second

// queue records what happens to the one message in it.
type queue struct {
	cfg      *config.Config
	finished string
	retryAt  time.Time
}

func (q *queue) Claim(int) ([]state.Note, error)   { return nil, nil }
func (q *queue) Retry(_ int64, at time.Time) error { q.retryAt = at; return nil }
func (q *queue) Org(id string) *config.Org         { return q.cfg.Org(id) }
func (q *queue) Finish(_ int64, delivered bool) error {
	q.finished = map[bool]string{true: "sent", false: "failed"}[delivered]
	return nil
}

func TestDeliveryFailures(t *testing.T) {
	const secret = "T000-very-secret"
	cfg, err := config.Parse([]byte(`
organizations:
  - id: acme
    destinations: [{name: ops, type: slack, url: "https://hooks.slack.com/services/` + secret + `"}]
`))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)

	for name, tc := range map[string]struct {
		transport transport
		dest      string
		retryIn   time.Duration // 0 means not retried
	}{
		"network error":   {func(*http.Request) (*http.Response, error) { return nil, errors.New("no route") }, "ops", 5 * time.Second},
		"server error":    {reply(503), "ops", 5 * time.Second},
		"rate limit":      {reply(429, "Retry-After", "90"), "ops", 90 * time.Second},
		"revoked webhook": {reply(404), "ops", 0},
		"redirect":        {reply(302, "Location", "http://evil.example"), "ops", 0},
		"unknown":         {reply(200), "removed", 0},
	} {
		t.Run(name, func(t *testing.T) {
			q := &queue{cfg: cfg}
			s := New(q, claim)
			s.SetTransport(tc.transport)
			now := time.Now()
			s.deliver(state.Note{ID: 7, Org: "acme", Destination: tc.dest, Payload: []byte("{}"), Created: now, Attempts: 1, Claimed: now.Add(claim)})
			if wait := q.retryAt.Sub(now).Round(time.Second); tc.retryIn == 0 && (q.finished != "failed" || !q.retryAt.IsZero()) {
				t.Errorf("a hopeless notification ended as %q, retry at %s", q.finished, q.retryAt)
			} else if tc.retryIn > 0 && (q.finished != "" || wait != tc.retryIn) {
				t.Errorf("%q, retry in %s, want %s", q.finished, wait, tc.retryIn)
			}
		})
	}
	t.Run("claim about to end", func(t *testing.T) {
		q := &queue{cfg: cfg}
		s := New(q, claim)
		s.SetTransport(transport(func(*http.Request) (*http.Response, error) {
			t.Error("sent although another node may be sending it too")
			return nil, errors.New("x")
		}))
		s.deliver(state.Note{ID: 7, Org: "acme", Destination: "ops", Payload: []byte("{}"), Claimed: time.Now().Add(claim / 3)})
	})
	if logs.Len() == 0 || strings.Contains(logs.String(), secret) {
		t.Errorf("the Slack address must not be logged:\n%s", &logs)
	}
}

func TestMessages(t *testing.T) {
	m := &Message{IncidentID: "i1", Severity: "critical", Title: "<!channel> & co is down", Node: "master", At: time.Now(),
		Fields: []Field{{"Reason", "status 500 <b>"}}}
	b, _ := json.Marshal(slackBody(m))
	var slack struct {
		Text        string
		Attachments []struct{ Text string }
	}
	json.Unmarshal(b, &slack)
	if slack.Text != ":red_circle: *&lt;!channel&gt; &amp; co is down*" || slack.Attachments[0].Text != "*Reason:* status 500 &lt;b&gt;" {
		t.Errorf("slack text is not escaped: %+v", slack)
	}
	m.Title = strings.Repeat("é", 2000)
	b, _ = json.Marshal(pagerDutyBody(m, "key"))
	var pd struct {
		RoutingKey string `json:"routing_key"`
		Action     string `json:"event_action"`
		Dedup      string `json:"dedup_key"`
		Payload    struct{ Summary, Source, Severity string }
	}
	json.Unmarshal(b, &pd)
	if pd.RoutingKey != "key" || pd.Action != "trigger" || pd.Dedup != "wireping-i1" || pd.Payload.Severity != "critical" || pd.Payload.Source != "master" {
		t.Errorf("pagerduty event: %+v", pd)
	}
	if n := len(pd.Payload.Summary); n == 0 || n > 1024 {
		t.Errorf("summary has %d bytes, PagerDuty accepts 1024", n)
	}
}
