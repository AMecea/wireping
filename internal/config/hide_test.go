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
