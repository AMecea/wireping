package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const edited = `
# kept
organizations:
  - id: acme
    name: Acme Retail
    limits: {checks: 5, min_interval: 10s}
    allow_private: [10.0.5.0/24]
    secrets: {api_token: hidden-token}
    destinations:
      - {name: ops, type: slack, url: "https://hooks.slack.com/hidden-hook"}
      - {name: oncall, type: pagerduty, routing_key: hidden-key, region: eu}
    alerts: [ops]
    tag_alerts: {"team:web": [oncall]}
    checks:
      - &api
        name: Public API
        url: https://api.example.com/health # the public one
        tags: [prod, team:web]
        retry_delay: 7s
        request:
          method: POST
          headers: {Authorization: "Bearer ${secret:api_token}", X-Literal: hidden-literal}
          body: hidden-body
          basic_auth: {username: hidden-user, password: hidden-password}
        expect: {status: [200, 3xx], json: {ok: true, count: "7"}}
      - {<<: *api, name: Second}
      - {name: Cache, type: tcp, address: "cache.example.com:6379", send: hidden-send, expect: {reply_contains: PONG}}
  - id: other
    secrets: {api_token: hidden-other}
    checks: [{name: Theirs, url: "https://other.example.com"}]
`

func text(s string) *string { return &s }

func form(t *testing.T, yaml []byte, id string) *CheckForm {
	t.Helper()
	f, err := Form(yaml, "acme", id)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFormHidesSecrets(t *testing.T) {
	for _, id := range []string{"public-api", "second", "cache"} {
		b, _ := json.Marshal(form(t, []byte(edited), id))
		if strings.Contains(string(b), "hidden-") {
			t.Errorf("%s: %s", id, b)
		}
	}
	f := form(t, []byte(edited), "public-api")
	if !f.Body.Set || !f.Password.Set || f.BearerToken.Set || len(f.Headers) != 2 || f.Interval != "" || f.Status != "200, 3xx" || !slices.Equal(f.Other, []string{"retry delay"}) {
		t.Errorf("form %+v", f)
	}
}

// Opening a check and saving it again changes nothing.
func TestSavingUnchanged(t *testing.T) {
	before, err := Parse([]byte(edited))
	if err != nil {
		t.Fatal(err)
	}
	now := []byte(edited)
	for i, id := range []string{"public-api", "second", "cache"} {
		if now, err = (&Edit{Org: "acme", Check: form(t, now, id)}).Make(now); err != nil {
			t.Fatal(id, err)
		}
		after, err := Parse(now)
		if err != nil {
			t.Fatal(err)
		}
		if a, b := before.Organizations[0].Checks[i], after.Organizations[0].Checks[i]; a.Rev != b.Rev {
			t.Errorf("%s changed from %+v to %+v", id, a, b)
		}
	}
	if !strings.Contains(string(now), "# the public one") {
		t.Errorf("comments are lost:\n%s", now)
	}
}

func TestEdits(t *testing.T) {
	api := func(change func(*CheckForm)) *Edit {
		f := form(t, []byte(edited), "public-api")
		change(f)
		return &Edit{Org: "acme", Check: f}
	}
	ref := form(t, []byte(edited), "second")
	for _, tc := range []struct {
		name string
		edit *Edit
		err  string            // or
		ok   func(o *Org) bool // about the result
		log  []string          // what the audit log says
	}{
		{"rename", api(func(f *CheckForm) { f.Name = "Shop: 100% #1" }), "", func(o *Org) bool {
			return o.Checks[0].ID == "public-api" && o.Checks[0].Name == "Shop: 100% #1" && o.Checks[0].Request.Headers["Authorization"] == "Bearer hidden-token"
		}, []string{"changed check public-api: id, name"}},
		{"replace a header, keep one, add one", api(func(f *CheckForm) {
			f.Headers = []Header{{"Authorization", nil}, {"X-Literal", text("no")}, {"X-New", text("007")}}
		}), "", func(o *Org) bool {
			h := o.Checks[0].Request.Headers
			return len(h) == 3 && h["Authorization"] == "Bearer hidden-token" && h["X-Literal"] == "no" && h["X-New"] == "007"
		}, []string{"changed check public-api: request.headers.X-Literal, request.headers.X-New"}},
		{"remove hidden values", api(func(f *CheckForm) { f.Body, f.Username, f.Password = Hidden{Value: text("")}, Hidden{}, Hidden{} }), "",
			func(o *Org) bool { r := o.Checks[0].Request; return r.Body == "" && r.BasicAuth == nil }, []string{"changed check public-api: request.basic_auth, request.body"}},
		{"a header without a value", api(func(f *CheckForm) { f.Headers = append(f.Headers, Header{Name: "X-Empty"}) }), `"X-Empty" is missing`, nil, nil},
		{"values that look like something else", api(func(f *CheckForm) {
			f.BodyContains, f.JSON = "true", []Pair{{"a", "1"}, {"b", `"1"`}, {"c", "ok"}, {"d", "null"}}
		}), "", func(o *Org) bool {
			e := o.Checks[0].Expect
			return e.BodyContains == "true" && e.JSON["a"] == 1 && e.JSON["b"] == "1" && e.JSON["c"] == "ok" && e.JSON["d"] == nil
		}, []string{"changed check public-api: expect.body_contains, expect.json.a, expect.json.b, expect.json.c, expect.json.count, expect.json.d, expect.json.ok"}},
		{"YAML in a value", api(func(f *CheckForm) { f.Name = "x\nallow_private: [0.0.0.0/0]" }), "", func(o *Org) bool {
			return len(o.AllowPrivate) == 1 && o.Checks[0].Name == "x\nallow_private: [0.0.0.0/0]"
		}, []string{"changed check public-api: id, name"}},
		{"another type", api(func(f *CheckForm) { f.Type, f.Target = "tls", "mail.example.com:465" }), "", func(o *Org) bool {
			c := o.Checks[0]
			return c.Type == TypeTLS && c.URL == "" && c.Request.Body == "" && c.Expect.JSON == nil && c.Tags[1] == "team:web"
		}, []string{"changed check public-api: address, expect, request, type, url"}},
		{"timing", api(func(f *CheckForm) { f.Interval, f.Retries, f.Paused, f.WarnDays = "1m", new(0), true, []int{} }), "", func(o *Org) bool {
			c := o.Checks[0]
			return c.Interval.Minutes() == 1 && *c.Retries == 0 && c.Paused && len(c.Certificate.WarnDays) == 0
		}, []string{"changed check public-api: certificate, interval, paused, retries"}},
		{"too often", api(func(f *CheckForm) { f.Interval = "1s" }), "below the organization minimum", nil, nil},
		{"a bad time", api(func(f *CheckForm) { f.Timeout = "soon" }), "the timeout must be a time", nil, nil},
		{"a bad status", api(func(f *CheckForm) { f.Status = "ok" }), "invalid status", nil, nil},
		{"a bad pattern", api(func(f *CheckForm) { f.BodyMatches = "(" }), "regular expression", nil, nil},
		{"an unknown secret", api(func(f *CheckForm) { f.Body.Value = text("${secret:nope}") }), `unknown secret "nope"`, nil, nil},
		{"the owner's files", api(func(f *CheckForm) { f.Body.Value = text("${file:/etc/shadow}") }), "only work in a file", nil, nil},
		{"the owner's variables", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "${env:HOME}", Type: "slack", Value: text("x")}}, "only work in a file", nil, nil},
		{"somebody was quicker", &Edit{Org: "acme", RemoveCheck: &CheckRef{"second", "0000"}}, ErrChanged.Error(), nil, nil},
		{"remove a check", &Edit{Org: "acme", RemoveCheck: &CheckRef{"second", ref.Rev}}, "", func(o *Org) bool { return len(o.Checks) == 2 }, []string{"removed check second"}},
		{"a new check", &Edit{Org: "acme", Check: &CheckForm{Name: "Ping", Type: "icmp", Target: "router.example.com"}}, "",
			func(o *Org) bool { return o.Checks[3].ID == "ping" }, []string{"added check ping"}},
		{"the same check twice", &Edit{Org: "acme", Check: &CheckForm{Name: "Cache", Type: "icmp", Target: "router.example.com"}}, `duplicate id "cache"`, nil, nil},
		{"a secret", &Edit{Org: "acme", Secret: &SecretEdit{"api_token", text("a: 'new' one")}}, "", func(o *Org) bool {
			return o.Checks[0].Request.Headers["Authorization"] == "Bearer a: 'new' one"
		}, []string{"changed secret api_token"}},
		{"a secret in use", &Edit{Org: "acme", Secret: &SecretEdit{"api_token", nil}}, `unknown secret "api_token"`, nil, nil},
		{"a new destination", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "web", Type: "slack", Value: text("https://hooks.slack.com/new")}}, "",
			func(o *Org) bool { return o.Destination("web").URL == "https://hooks.slack.com/new" }, []string{"added destination web"}},
		{"a destination elsewhere", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "web", Type: "slack", Value: text("https://evil.example.com/x")}}, "hooks.slack.com", nil, nil},
		{"a destination without its key", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "ops", Type: "pagerduty"}}, "is missing", nil, nil},
		{"the region only", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "oncall", Type: "pagerduty", Region: "us"}}, "",
			func(o *Org) bool {
				d := o.Destination("oncall")
				return d.RoutingKey == "hidden-key" && d.Region == "us"
			}, []string{"changed destination oncall"}},
		{"a Telegram group", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "phones", Type: "telegram", Chat: " -1001234567890 ", Value: text("12:AB-c_d")}}, "",
			func(o *Org) bool {
				return *o.Destination("phones") == Destination{Name: "phones", Type: "telegram", BotToken: "12:AB-c_d", ChatID: "-1001234567890"}
			}, []string{"added destination phones"}},
		{"another service", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "oncall", Type: "telegram", Chat: "@ops", Value: text("12:x")}}, "",
			func(o *Org) bool {
				return *o.Destination("oncall") == Destination{Name: "oncall", Type: "telegram", BotToken: "12:x", ChatID: "@ops"}
			}, []string{"changed destination oncall"}},
		{"another service without its token", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "oncall", Type: "telegram", Chat: "1"}}, "is missing", nil, nil},
		{"a token that leads elsewhere", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "x", Type: "telegram", Chat: "1", Value: text("12:x/../../y")}}, "@BotFather", nil, nil},
		{"no chat", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "x", Type: "telegram", Value: text("12:x")}}, "chat_id must be", nil, nil},
		{"a destination in use", &Edit{Org: "acme", Destination: &DestinationEdit{Name: "ops", Remove: true}}, `unknown destination "ops"`, nil, nil},
		{"default alerts", &Edit{Org: "acme", Alerts: &[]string{"ops", "oncall"}}, "", func(o *Org) bool { return len(o.Alerts) == 2 }, []string{"changed the default alerts"}},
		{"a tag", &Edit{Org: "acme", Tag: &TagEdit{"team:web", nil, true}}, "", func(o *Org) bool {
			return len(o.TagAlerts) == 0 && o.PausedCheck(o.Checks[0])
		}, []string{"paused tag team:web", "removed alerts for tag team:web"}},
		{"the name", &Edit{Org: "acme", Name: text("Acme")}, "", func(o *Org) bool { return o.Name == "Acme" }, []string{"changed the name of the organization"}},
		{"limits", &Edit{Org: "acme", Limits: &LimitsEdit{3, "30s", nil}}, "", func(o *Org) bool { return o.Limits.Checks == 3 && o.AllowPrivate == nil },
			[]string{"changed the limits", "changed the private networks that checks may reach"}},
		{"fewer checks than there are", &Edit{Org: "acme", Limits: &LimitsEdit{2, "30s", nil}}, "exceed the limit", nil, nil},
		{"no network", &Edit{Org: "acme", Limits: &LimitsEdit{3, "30s", []string{"10.0.0.1"}}}, "not a network", nil, nil},
		{"an unknown organization", &Edit{Org: "nobody", Name: text("x")}, "no such organization", nil, nil},
		{"the platform", &Edit{Org: PlatformOrg, Name: text("x")}, "no such organization", nil, nil},
		{"nothing", &Edit{Org: "acme"}, "nothing to change", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tc.edit.Make([]byte(edited))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) || strings.Contains(err.Error(), "hidden-") {
					t.Errorf("error %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c, err := Parse(out)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.ok(c.Org("acme")) {
				t.Errorf("result:\n%s", out)
			}
			var log []string
			for _, ch := range Changes([]byte(edited), out) {
				if ch.Org != "acme" {
					t.Errorf("changed %s in %s too", ch.What, ch.Org)
				}
				log = append(log, ch.What)
			}
			if !slices.Equal(log, tc.log) {
				t.Errorf("log %q, want %q", log, tc.log)
			}
		})
	}
}

func TestNewOrganization(t *testing.T) {
	e := &Edit{Org: "third", Create: text("Third"), Limits: &LimitsEdit{20, "1m", []string{"10.1.0.0/16"}}}
	if e.Needs() != PlatformOrg || (&Edit{Org: "acme", Limits: &LimitsEdit{}}).Needs() != PlatformOrg || (&Edit{Org: "acme", Name: text("x")}).Needs() != "acme" {
		t.Error("the wrong people may do this")
	}
	out, err := e.Make([]byte(edited))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := Parse(out)
	if o := c.Org("third"); o == nil || o.Limits.Checks != 20 || len(o.AllowPrivate) != 1 {
		t.Errorf("created %+v", o)
	}
	if ch := Changes([]byte(edited), out); len(ch) != 1 || ch[0] != (Change{"third", "added the organization"}) {
		t.Errorf("log %v", ch)
	}
	e.Org = "acme"
	if _, err := e.Make([]byte(edited)); err == nil || !strings.Contains(err.Error(), "duplicate id") {
		t.Errorf("created it twice: %v", err)
	}
}

func TestExportAndFill(t *testing.T) {
	file, err := Export([]byte(edited), 42)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"hidden-token", "hidden-hook", "hidden-key", "hidden-other"} {
		if strings.Contains(string(file), s) {
			t.Errorf("exported %s", s)
		}
	}
	file, err = resolve(file)
	if err != nil {
		t.Fatal(err)
	}
	back, revision, err := Fill(file, []byte(edited))
	if err != nil || revision != 42 {
		t.Fatal(revision, err)
	}
	if ch := Changes([]byte(edited), back); len(ch) != 0 {
		t.Errorf("changed on the way: %v", ch)
	}
	if strings.Contains(string(back), "revision") { // older versions refuse unknown settings
		t.Error("the revision is still in there")
	}
	if check, _, err := Fill(file, nil); err != nil {
		t.Error(err)
	} else if _, err := Parse(check); err != nil {
		t.Errorf("an exported file does not pass wireping validate: %v", err)
	}
	moved := strings.Replace(string(file), "name: ops", "name: moved", 1)
	if _, _, err := Fill([]byte(moved), []byte(edited)); err == nil || !strings.Contains(err.Error(), "no saved value for organization acme destination moved") {
		t.Errorf("a value nobody has: %v", err)
	}
	if same, n, err := Fill([]byte(edited), nil); string(same) != edited || n != 0 || err != nil {
		t.Error("a normal file was changed")
	}
}
