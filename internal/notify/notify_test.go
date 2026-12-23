package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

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

func TestTelegram(t *testing.T) {
	const token = "123456:ABC-hidden_token"
	cfg, err := config.Parse([]byte(`
organizations:
  - id: acme
    destinations: [{name: phones, type: telegram, bot_token: "` + token + `", chat_id: -100200}]
`))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)

	refuse := func(code int, body string) (int, string) { return code, `{"ok":false,"error_code":1,` + body + `}` }
	for name, tc := range map[string]struct {
		answer   func(chat string) (int, string)
		finished string
		retryIn  time.Duration
		chats    []string
	}{
		"sent":       {func(string) (int, string) { return 200, `{"ok":true,"result":{}}` }, "sent", 0, []string{"-100200"}},
		"no network": {func(string) (int, string) { return 0, "" }, "", 5 * time.Second, []string{"-100200"}},
		"rate limit": {func(string) (int, string) {
			return refuse(429, `"description":"Too Many Requests: retry after 90","parameters":{"retry_after":90}`)
		}, "", 90 * time.Second, []string{"-100200"}},
		"wrong token":   {func(string) (int, string) { return refuse(401, `"description":"Unauthorized"`) }, "failed", 0, []string{"-100200"}},
		"not in a chat": {func(string) (int, string) { return refuse(403, `"description":"Forbidden: bot was kicked"`) }, "failed", 0, []string{"-100200"}},
		"a group with a new ID": {func(chat string) (int, string) {
			if chat == "-100200" {
				return refuse(400, `"description":"Bad Request: group chat was upgraded to a supergroup chat","parameters":{"migrate_to_chat_id":-1001234567890}`)
			}
			return 200, `{"ok":true}`
		}, "sent", 0, []string{"-100200", "-1001234567890"}},
	} {
		t.Run(name, func(t *testing.T) {
			q := &queue{cfg: cfg}
			s := New(q, claim)
			var chats []string
			s.SetTransport(transport(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != "https://api.telegram.org/bot"+token+"/sendMessage" || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("sent to %s", r.URL)
				}
				var body struct {
					Chat string `json:"chat_id"`
				}
				json.NewDecoder(r.Body).Decode(&body)
				chats = append(chats, body.Chat)
				code, answer := tc.answer(body.Chat)
				if code == 0 {
					return nil, errors.New("no route")
				}
				return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(answer)), Request: r}, nil
			}))
			now := time.Now()
			s.deliver(state.Note{ID: 7, Org: "acme", Destination: "phones", Payload: []byte("{}"), Created: now, Attempts: 1, Claimed: now.Add(claim)})
			wait := time.Duration(0)
			if !q.retryAt.IsZero() {
				wait = q.retryAt.Sub(now).Round(time.Second)
			}
			if q.finished != tc.finished || wait != tc.retryIn || !slices.Equal(chats, tc.chats) {
				t.Errorf("%q, retry in %s, sent to %v", q.finished, wait, chats)
			}
		})
	}
	if s := logs.String(); strings.Contains(s, "hidden") || !strings.Contains(s, "chat_id=-1001234567890") || !strings.Contains(s, "bot was kicked") {
		t.Errorf("the log says:\n%s", s)
	}
}

func TestTelegramMessages(t *testing.T) {
	text := func(m *Message) string {
		b, _ := json.Marshal(telegramBody(m, "@ops"))
		var out struct {
			Chat, Text, Mode string
			ChatID           string `json:"chat_id"`
			ParseMode        string `json:"parse_mode"`
		}
		if err := json.Unmarshal(b, &out); err != nil || out.ChatID != "@ops" || out.ParseMode != "HTML" {
			t.Fatalf("%s: %v", b, err)
		}
		return out.Text
	}
	m := &Message{Severity: "critical", Title: "<b> & co is down", Fields: []Field{{"Reason", "got </b>@everyone"}, {"Since", "today"}}}
	if got, want := text(m), "🔴 <b>&lt;b&gt; &amp; co is down</b>\n<b>Reason:</b> got &lt;/b&gt;@\u2060everyone\n<b>Since:</b> today"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	m.Severity = "warning"
	if !strings.HasPrefix(text(m), "🟡 ") {
		t.Error("a warning looks like an outage")
	}
	m.Resolved = true
	if !strings.HasPrefix(text(m), "🟢 ") {
		t.Error("the end of an incident looks like an outage")
	}
	plain := strings.NewReplacer("<b>", "", "</b>", "", "&lt;", "<", "&gt;", ">", "&amp;", "&")
	for _, long := range []string{"x", "é", "🔴", "@", "<", "&"} {
		m := &Message{Title: strings.Repeat(long, 5000)}
		for range 10 {
			m.Fields = append(m.Fields, Field{"Reason", strings.Repeat(long, 5000)})
		}
		got := text(m)
		if n := len(utf16.Encode([]rune(plain.Replace(got)))); n > 4096 || n < 700 || strings.Contains(got, "\ufffd") {
			t.Errorf("%s: %d characters, Telegram accepts 4096", long, n)
		}
	}
}
