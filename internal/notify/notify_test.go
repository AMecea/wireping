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

	"uptimed/internal/config"
	"uptimed/internal/store"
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
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			s := New(cfg, st)
			s.SetTransport(tc.transport)
			now := time.Now()
			i := &store.Incident{ID: "i", Org: "acme", CheckID: "c", Kind: "down", Opened: now}
			if err := st.SaveIncident(i, []store.Notification{{Key: "k", Destination: tc.dest, Payload: []byte("{}"), Created: now}}); err != nil {
				t.Fatal(err)
			}
			notes, _ := st.Claim(now, 1)
			s.deliver(notes[0])
			if tc.retryIn == 0 {
				if n, _ := st.Claim(now.Add(100*time.Hour), 1); len(n) != 0 {
					t.Error("a hopeless notification is retried")
				}
				return
			}
			if n, _ := st.Claim(now.Add(tc.retryIn-2*time.Second), 1); len(n) != 0 {
				t.Error("retried too early")
			}
			if n, _ := st.Claim(now.Add(tc.retryIn+2*time.Second), 1); len(n) != 1 {
				t.Error("not retried")
			}
		})
	}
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
	if pd.RoutingKey != "key" || pd.Action != "trigger" || pd.Dedup != "uptimed-i1" || pd.Payload.Severity != "critical" || pd.Payload.Source != "master" {
		t.Errorf("pagerduty event: %+v", pd)
	}
	if n := len(pd.Payload.Summary); n == 0 || n > 1024 {
		t.Errorf("summary has %d bytes, PagerDuty accepts 1024", n)
	}
}
