package config

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	hiddenMark = "[hidden]"
	leastCut   = 8 // characters of a secret that are enough to recognize it
)

// Hider removes an organization's secrets from texts that people see. Targets
// can repeat what they were sent, so secrets turn up in unexpected places.
type Hider []string

// Hides collects everything secret of an organization, and of checks that are
// not saved yet.
func (o *Org) Hides(drafts ...*Check) Hider {
	var h Hider
	add := func(values ...string) {
		for _, v := range values {
			v = strings.TrimSpace(v)
			if len(v) < 4 { // it would turn harmless texts into nonsense
				continue
			}
			inJSON, _ := json.Marshal(v)
			quoted := strconv.Quote(v)
			h = append(h, v, url.QueryEscape(v), url.PathEscape(v), string(inJSON[1:len(inJSON)-1]), quoted[1:len(quoted)-1])
		}
	}
	for _, v := range o.Secrets {
		add(v)
	}
	for _, d := range o.Destinations {
		add(d.URL, d.RoutingKey, d.BotToken)
		if u, err := url.Parse(d.URL); err == nil {
			add(strings.TrimPrefix(u.Path, "/"), u.RawQuery)
		}
	}
	for _, c := range slices.Concat(o.Checks, drafts) {
		for name, v := range c.Request.Headers {
			if harmless(name) {
				continue
			}
			add(v)
			if _, token, ok := strings.Cut(v, " "); ok && len(token) >= leastCut { // Bearer ...
				add(token)
			}
		}
		add(c.Request.BearerToken, c.Request.Body, c.Send)
		if a := c.Request.BasicAuth; a != nil {
			add(a.Username, a.Password, base64.StdEncoding.EncodeToString([]byte(a.Username+":"+a.Password)))
		}
		if u, err := url.Parse(c.URL); err == nil {
			for _, values := range u.Query() {
				add(values...)
			}
			if p, ok := u.User.Password(); ok {
				add(p, u.User.Username())
			}
		}
	}
	slices.SortFunc(h, func(a, b string) int { // long ones first, because they can contain others
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return slices.Compact(h)
}

// harmless headers say what the answer should look like, and help to understand
// a failure.
func harmless(header string) bool {
	return slices.Contains([]string{"accept", "accept-encoding", "accept-language", "cache-control", "content-type", "host", "user-agent"}, strings.ToLower(header))
}

// Clean returns s without secrets, and without characters that could change how
// the text around it is shown.
func (h Hider) Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && !unicode.Is(unicode.Bidi_Control, r) {
			return r
		}
		return ' '
	}, s)
	for _, v := range h {
		s = strings.ReplaceAll(s, v, hiddenMark)
	}
	// Long texts are cut off, and that can be in the middle of a secret.
	if body, cut := strings.CutSuffix(s, "..."); cut {
		for _, v := range h {
			for n := len(v) - 1; n >= leastCut; n-- {
				if rest, ok := strings.CutSuffix(body, v[:n]); ok {
					return rest + hiddenMark + "..."
				}
			}
		}
	}
	return s
}

// ShownTarget returns the address of a check for people. What comes after the
// path can hold a key.
func (c *Check) ShownTarget() string {
	if c.URL == "" {
		return c.Address
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return "a URL"
	}
	out := u.Scheme + "://" + u.Host + u.EscapedPath()
	if u.RawQuery != "" {
		out += "?..."
	}
	return out
}
