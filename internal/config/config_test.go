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
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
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
