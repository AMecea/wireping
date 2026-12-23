package config

import (
	"strings"
	"testing"
	"time"
)

const example = `
organizations:
  - id: acme
    name: Acme Retail
    secrets:
      api_token: ${env:TEST_API_TOKEN}
    destinations:
      - { name: ops, type: slack, url: "https://hooks.slack.com/services/T/B/ops" }
      - { name: pay, type: slack, url: "https://hooks.slack.com/services/T/B/pay" }
      - { name: pay-again, type: slack, url: "https://hooks.slack.com/services/T/B/pay" }
      - { name: oncall, type: pagerduty, routing_key: abc, region: eu }
    alerts: [ops, oncall]
    tag_alerts:
      team:payments: [pay, oncall]
      team:shop: [pay-again]
    paused_tags: [maintenance]
    checks:
      - name: Public API
        url: https://api.example.com/health
        tags: [prod, team:payments, team:shop]
        interval: 30s
        timeout: 10s
        request:
          method: post
          headers:
            Authorization: Bearer ${secret:api_token}
            Content-Type: application/json
          body: '{"ping": true}'
          follow_redirects: false
        expect:
          status: [200, 204, 3xx]
          headers: { Content-Type: application/json }
          body_contains: "healthy"
          json: { database.status: ok }
          max_response_time: 800ms
        certificate:
          warn_days: [30, 14, 7, 3, 1]
      - { name: Mail, type: tls, address: "mail.example.com:465", tags: [maintenance] }
`

func TestExampleFromPlan(t *testing.T) {
	t.Setenv("TEST_API_TOKEN", "s3cret")
	resolved, err := resolve([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_API_TOKEN", "different on other nodes")
	c, err := Parse(resolved)
	if err != nil {
		t.Fatal(err)
	}
	o := c.Organizations[0]
	api, mail := o.Checks[0], o.Checks[1]
	if api.ID != "public-api" || api.Type != TypeHTTP || api.Request.Method != "POST" {
		t.Errorf("unexpected check: %+v", api)
	}
	if got := api.Request.Headers["Authorization"]; got != "Bearer s3cret" {
		t.Errorf("secret not filled in: %q", got)
	}
	if *api.Request.FollowRedirects || !*mail.Request.FollowRedirects {
		t.Error("follow_redirects: want explicit false kept and default true")
	}
	if api.Expect.Status[2] != (StatusRange{300, 399}) {
		t.Errorf("3xx parsed as %v", api.Expect.Status[2])
	}
	if mail.Interval != 30*time.Second || mail.Timeout != 10*time.Second {
		t.Errorf("defaults not applied: %+v", mail)
	}
	if !o.PausedCheck(mail) || o.PausedCheck(api) {
		t.Error("pausing by tag is wrong")
	}
	// Two tags lead to the same Slack channel: it must appear once.
	var names []string
	for _, d := range o.AlertsFor(api) {
		names = append(names, d.Name)
	}
	if got := strings.Join(names, ","); got != "pay,oncall" {
		t.Errorf("tag routing gave %s", got)
	}
	if len(o.AlertsFor(mail)) != 2 {
		t.Error("a check without routed tags must use the default alerts")
	}
}

func TestExampleFile(t *testing.T) {
	t.Setenv("API_TOKEN", "t")
	t.Setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/x")
	t.Setenv("PAGERDUTY_ROUTING_KEY", "k")
	if _, _, err := Load("../../wireping.example.yaml"); err != nil {
		t.Error(err)
	}
}

func TestRejected(t *testing.T) {
	org := func(rest string) string { return "organizations:\n  - id: a\n" + rest }
	check := func(c string) string { return org("    checks:\n      - {name: x, " + c + "}\n") }
	for name, tc := range map[string]struct{ yaml, want string }{
		"empty":               {"", "no organizations"},
		"unknown setting":     {check("url: http://x.com, intervall: 5s"), "intervall"},
		"no type":             {check("address: x:1"), "type must be"},
		"password in url":     {check("url: http://u:p@x.com"), "must not contain credentials"},
		"secret in url":       {check(`url: "http://x.com/?k=${secret:k}"`), "must not contain credentials"},
		"unknown secret":      {check(`url: http://x.com, request: {body: "${secret:nope}"}`), `unknown secret "nope"`},
		"env from a check":    {check(`url: http://x.com, request: {body: "${env:HOME}"}`), "checks can only use"},
		"header injection":    {check(`url: http://x.com, request: {headers: {A: "b\r\nC: d"}}`), "line breaks"},
		"too frequent":        {check("url: http://x.com, interval: 1s"), "below the organization minimum"},
		"unknown destination": {check("url: http://x.com, alerts: [nope]"), "unknown destination"},
		"bad status":          {check("url: http://x.com, expect: {status: [99]}"), "invalid status"},
		"bad pattern":         {check(`url: http://x.com, expect: {body_matches: "("}`), "missing closing"},
		"slack elsewhere":     {org("    destinations: [{name: s, type: slack, url: 'https://hooks.slack.com.evil.example/x'}]\n"), "hooks.slack.com"},
		"over limit":          {org("    limits: {checks: 1}\n    checks: [{name: a, url: http://x.com}, {name: b, url: http://x.com}]\n"), "exceed the limit"},
		"duplicate check":     {org("    checks: [{name: a b, url: http://x.com}, {name: A-B, url: http://x.com}]\n"), "duplicate id"},
		"duplicate org":       {"organizations: [{id: a}, {id: a}]", "duplicate id"},
		"ping a port":         {check("type: icmp, address: 'x.com:80'"), "without a port"},
		"ping a url":          {check("type: icmp, url: 'http://x.com'"), "use address, not url"},
		"ping nothing":        {check("type: icmp"), "address must be"},
		"ping with payload":   {check("type: icmp, address: x.com, send: hi"), "only for tcp and udp"},
		"http with reply":     {check("url: http://x.com, expect: {reply_contains: hi}"), "only for tcp and udp"},
		"udp without port":    {check("type: udp, address: x.com, send: hi, expect: {reply_contains: ho}"), "host:port"},
		"udp only":            {check("type: udp, address: 'x.com:53'"), "UDP has no connection"},
		"udp without reply":   {check("type: udp, address: 'x.com:53', send: hi"), "UDP has no connection"},
		"udp without payload": {check("type: udp, address: 'x.com:53', expect: {reply_contains: hi}"), "UDP has no connection"},
		"tcp without reply":   {check("type: tcp, address: 'x.com:53', send: hi"), "proves no more than the connection"},
		"text and hex":        {check("type: tcp, address: 'x.com:53', send: hi, send_hex: 00, expect: {reply_contains: ho}"), "not both"},
		"large payload":       {check("type: udp, address: 'x.com:53', send: " + strings.Repeat("x", 1025) + ", expect: {reply_contains: ho}"), "at most 1024 bytes"},
		"large hex payload":   {check("type: udp, address: 'x.com:53', send_hex: '" + strings.Repeat("00", 1025) + "', expect: {reply_contains: ho}"), "at most 1024 bytes"},
		"secret in reply":     {check("type: udp, address: 'x.com:53', send: hi, expect: {reply_contains: '${secret:x}'}"), "alerts show it"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestPayloads(t *testing.T) {
	for given, want := range map[string]string{
		`send: "PING\r\n"`:               "PING\r\n",
		`send: "a${secret:s}\0"`:         "as3cret\x00",
		`send_hex: "00 ff\n 1B"`:         "\x00\xff\x1b",
		`send_hex: 0010`:                 "\x00\x10", // YAML alone would read a number
		`send_hex: "ff${secret:digits}"`: "\xff\x0a",
	} {
		in := `organizations: [{id: a, secrets: {s: s3cret, digits: "0a"}, checks: [{name: x, type: udp, address: "[2001:db8::1]:53", ` + given + `, expect: {reply_contains_hex: "81 80"}}]}]`
		resolved, err := resolve([]byte(in)) // what the other nodes get
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse(resolved)
		if err != nil {
			t.Errorf("%s: %v", given, err)
			continue
		}
		if k := c.Organizations[0].Checks[0]; string(k.Payload) != want || string(k.Expect.Reply) != "\x81\x80" {
			t.Errorf("%s became %q, reply %q", given, k.Payload, k.Expect.Reply)
		}
	}
	for _, given := range []string{`send_hex: "${secret:s}"`, `send: "${secret:s}", send_hex: "${secret:s}"`, `send: "${secret:s}${secret:long}"`} {
		_, err := Parse([]byte(`organizations: [{id: a, secrets: {s: hidden, long: ` + strings.Repeat("hidden", 200) + `}, checks: [{name: x, type: tcp, address: "x:1", ` + given + `, expect: {reply_contains: x}}]}]`))
		if err == nil || strings.Contains(err.Error(), "hidden") || strings.Contains(err.Error(), "'h'") {
			t.Errorf("%s: %v", given, err)
		}
	}
}

func TestPingAddresses(t *testing.T) {
	for _, a := range []string{"example.com", "192.0.2.1", "2001:db8::1"} {
		if _, err := Parse([]byte("organizations: [{id: a, checks: [{name: x, type: icmp, address: '" + a + "'}]}]")); err != nil {
			t.Error(err)
		}
	}
}

// During an update, nodes with different versions vote on the same checks. Their
// votes count only if they agree on the revision.
func TestRevisionIsTheSameOnOlderVersions(t *testing.T) {
	c, err := Parse([]byte(strings.ReplaceAll(example, "${env:TEST_API_TOKEN}", "s3cret") +
		"      - { name: Port, type: tcp, address: \"db.example.com:5432\" }\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"41c20afe266d518c", "dbc033e8f9eec9f5", "f22b663947b418ce"} { // from the version before icmp and udp
		if k := c.Organizations[0].Checks[i]; k.Rev != want {
			t.Errorf("%s has revision %s, want %s", k.ID, k.Rev, want)
		}
	}
	if c.Needs() != 0 {
		t.Error("older nodes would be asked to update for nothing")
	}
}

func TestNewChecksHaveRevisionsAndNeedUpdatedNodes(t *testing.T) {
	seen := map[string]string{}
	for _, check := range []string{
		"type: icmp, address: x.com",
		"type: tcp, address: 'x.com:1', expect: {reply_contains: a}",
		"type: tcp, address: 'x.com:1', expect: {reply_contains: b}",
		"type: tcp, address: 'x.com:1', send: a, expect: {reply_contains: b}",
		"type: udp, address: 'x.com:1', send_hex: fe, expect: {reply_contains: b}",
		"type: udp, address: 'x.com:1', send_hex: ff, expect: {reply_contains: b}", // not valid text either
	} {
		c, err := Parse([]byte("organizations: [{id: a, checks: [{name: x, " + check + "}]}]"))
		if err != nil {
			t.Fatal(err)
		}
		rev := c.Organizations[0].Checks[0].Rev
		if seen[rev] != "" {
			t.Errorf("%q and %q have the same revision", check, seen[rev])
		}
		seen[rev] = check
		if c.Needs() != 1 {
			t.Errorf("%q would be sent to nodes that cannot read it", check)
		}
	}
}

func TestSecretsStayInTheirOrganization(t *testing.T) {
	_, err := Parse([]byte(`
organizations:
  - {id: a, secrets: {token: hidden}}
  - {id: b, checks: [{name: x, url: http://x.com, request: {bearer_token: "${secret:token}"}}]}
`))
	if err == nil || !strings.Contains(err.Error(), "unknown secret") {
		t.Errorf("organization b read a secret of a: %v", err)
	}
}

func TestReferences(t *testing.T) {
	t.Setenv("TEST_VALUE", "a: \"b\"\nc # d")
	b, err := resolve([]byte("organizations: [{id: a, secrets: {x: '${env:TEST_VALUE}'}, checks: [{name: '${env:TEST_VALUE}', url: http://x.com}]}]"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if o := c.Organizations[0]; o.Secrets["x"] != "a: \"b\"\nc # d" || o.Checks[0].Name != "${env:TEST_VALUE}" {
		t.Errorf("secret %q, check name %q", o.Secrets["x"], o.Checks[0].Name)
	}
	if _, err := resolve([]byte("platform: {destinations: [{url: '${env:TEST_UNSET}'}]}")); err == nil || !strings.Contains(err.Error(), "line 1: environment variable TEST_UNSET") {
		t.Errorf("missing variable: %v", err)
	}
}

func TestRevisionFollowsTheDefinition(t *testing.T) {
	rev := func(secret, rest string) string {
		c, err := Parse([]byte("organizations: [{id: a, secrets: {s: " + secret + "}, checks: [{name: x, url: http://x.com, request: {bearer_token: '${secret:s}'}" + rest + "}]}]"))
		if err != nil {
			t.Fatal(err)
		}
		return c.Organizations[0].Checks[0].Rev
	}
	base := rev("one", "")
	if base == "" || rev("one", "") != base {
		t.Error("the same definition must have the same revision")
	}
	if rev("two", "") == base || rev("one", ", expect: {body_matches: a+}") == base || rev("one", ", expect: {body_matches: a+}") == rev("one", ", expect: {body_matches: b+}") {
		t.Error("a change was not noticed")
	}
}

func TestPlatformAlerts(t *testing.T) {
	c, err := Parse([]byte("platform: {destinations: [{name: infra, type: slack, url: 'https://hooks.slack.com/x'}]}\norganizations: [{id: a}]"))
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Org(PlatformOrg).AlertsFor(&Check{}); len(d) != 1 || d[0].Name != "infra" {
		t.Errorf("%v", d)
	}
	if _, err := Parse([]byte("organizations: [{id: _platform}]")); err == nil {
		t.Error("an organization took the reserved name")
	}
}

func TestTelegramNeedsUpdatedNodes(t *testing.T) {
	const phones = `destinations: [{name: phones, type: telegram, bot_token: "12:x", chat_id: -5}]`
	for name, file := range map[string]string{
		"an organization": "organizations: [{id: a, " + phones + ", checks: [{name: x, type: icmp, address: x.com}]}]",
		"the platform":    "platform: {" + phones + "}\norganizations: [{id: a}]",
	} {
		c, err := Parse([]byte(file))
		if err != nil {
			t.Fatal(err)
		}
		if c.Needs() != 3 {
			t.Errorf("%s: would be sent to nodes that cannot read it", name)
		}
	}
	c, err := Parse([]byte(`organizations: [{id: a, alerts: [one, same, two], destinations: [
		{name: one, type: telegram, bot_token: "12:x", chat_id: -5}, {name: same, type: telegram, bot_token: "12:x", chat_id: "-5"}, {name: two, type: telegram, bot_token: "12:x", chat_id: -6}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Organizations[0].AlertsFor(&Check{}); len(got) != 2 || got[1].Name != "two" {
		t.Errorf("an alert would go to %d chats", len(got))
	}
	if h := c.Organizations[0].Hides(); h.Clean("bot12:x/sendMessage") != "bot[hidden]/sendMessage" {
		t.Error("the token is shown")
	}
}
