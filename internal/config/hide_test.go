package config

import (
	"strings"
	"testing"
)

func TestHider(t *testing.T) {
	c, err := Parse([]byte(strings.ReplaceAll(edited, "https://api.example.com/health", "https://api.example.com/health?key=hidden-query%20x")))
	if err != nil {
		t.Fatal(err)
	}
	draft := &Check{Request: Request{BearerToken: "not-saved-yet"}}
	h := c.Org("acme").Hides(draft)
	for in, want := range map[string]string{
		"nothing to hide":                                "nothing to hide",
		"got Bearer hidden-token back":                   "got [hidden] back",
		"got hidden-token back":                          "got [hidden] back",
		"hidden-literal and hidden-password":             "[hidden] and [hidden]",
		"https://hooks.slack.com/hidden-hook refused":    "[hidden] refused",
		"/hidden-hook":                                   "/[hidden]",
		"key=hidden-query+x or hidden-query x":           "key=[hidden] or [hidden]",
		"not-saved-yet":                                  "[hidden]",
		"a long text with hidden-pas...":                 "a long text with [hidden]...",
		"hidden-other":                                   "hidden-other", // belongs to somebody else, who would not see this text
		"two\nlines \u202egnp.exe\u2066 \x1b[31mred\x00": "two lines  gnp.exe   [31mred ",
	} {
		if got := h.Clean(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	if s := c.Org("acme").Checks[0].ShownTarget(); s != "https://api.example.com/health?..." {
		t.Errorf("target %s", s)
	}
}

// Targets repeat what they were sent in other forms, too.
func TestHiderKnowsOtherForms(t *testing.T) {
	o := &Org{Checks: []*Check{{Request: Request{
		Headers:   map[string]string{"X-Key": `p&ss<w>"rd"`, "X-Short": "abc123", "Accept": "application/json", "Content-Type": "text/plain; x=1"},
		BasicAuth: &BasicAuth{Username: "me", Password: "hidden-password"},
	}, URL: "https://example.com/?format=plain"}}}
	h := o.Hides()
	for in, want := range map[string]string{
		`"p\u0026ss\u003cw\u003e\"rd\""`:            `"[hidden]"`,
		`p&ss<w>\"rd\"`:                             `[hidden]`,
		"Basic bWU6aGlkZGVuLXBhc3N3b3Jk":            "Basic [hidden]",
		`is "text/html", expected application/json`: `is "text/html", expected application/json`,
		"key abc123 is wrong":                       "key [hidden] is wrong", // short, but it can still be one
	} {
		if got := h.Clean(in); got != want {
			t.Errorf("%s became %s, want %s", in, got, want)
		}
	}
}

func TestExportHidesWhatChecksSend(t *testing.T) {
	whole := `
organizations:
  - id: acme
    secrets: {token: hidden-token}
    destinations: [{name: phones, type: telegram, bot_token: "12:hidden-bot", chat_id: -100200}]
    checks:
      - name: Public API
        url: https://api.example.com/
        request:
          method: POST
          headers: {Authorization: "Bearer ${secret:token}", X-Key: hidden-header, Accept: text/plain}
          body: hidden-body
          basic_auth: {username: hidden-user, password: hidden-password}
      - {name: Cache, id: other, type: tcp, address: "cache.example.com:6379", send_hex: "ff 00", expect: {reply_contains: x}}
`
	file, err := Export([]byte(whole), 3)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(file); strings.Contains(s, "hidden-") || strings.Contains(s, "ff 00") || !strings.Contains(s, "Bearer ${secret:token}") || !strings.Contains(s, "Accept: text/plain") || !strings.Contains(s, "chat_id: -100200") {
		t.Errorf("exported\n%s", s)
	}
	if check, _, err := Fill(file, nil); err != nil {
		t.Error(err)
	} else if _, err := Parse(check); err != nil {
		t.Errorf("does not pass wireping validate: %v", err)
	}
	back, _, err := Fill(file, []byte(whole))
	if err != nil {
		t.Fatal(err)
	}
	if ch := Changes([]byte(whole), back); len(ch) != 0 {
		t.Errorf("changed on the way: %v", ch)
	}
}
