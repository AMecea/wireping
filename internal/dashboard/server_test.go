package dashboard

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"wireping/internal/cluster"
	"wireping/internal/config"
	"wireping/internal/limit"
	"wireping/internal/state"
)

const word = "correct horse battery"

// Everything that must stay on the server contains "hidden-".
const secrets = `
platform:
  destinations: [{name: infra, type: slack, url: "https://hooks.slack.com/hidden-platform-hook"}]
organizations:
  - id: acme
    name: Acme Retail
    limits: {min_interval: 100ms}
    allow_private: [127.0.0.0/8]
    secrets: {api_token: hidden-secret, unused: hidden-unused}
    destinations:
      - {name: ops, type: slack, url: "https://hooks.slack.com/services/hidden-hook"}
      - {name: oncall, type: pagerduty, routing_key: hidden-routing-key}
      - {name: phones, type: telegram, bot_token: "12:hidden-bot", chat_id: "-100200"}
    alerts: [ops, oncall]
    tag_alerts: {"team:web": [ops]}
    checks:
      - name: Shop
        url: "ECHO/shop?key=private-query"
        tags: [prod, "team:web"]
        interval: 100ms
        retries: 0
        request:
          method: POST
          headers: {Authorization: "Bearer ${secret:api_token}", X-Literal: hidden-literal}
          body: hidden-body
        expect: {json: {all: nothing}}
      - name: Login
        url: "ECHO/login"
        interval: 100ms
        request: {basic_auth: {username: hidden-user, password: hidden-password}}
        expect: {json: {all: nothing}}
      - {name: Bearer, url: "ECHO/bearer", interval: 100ms, retries: 0, request: {bearer_token: hidden-bearer}, expect: {json: {all: nothing}}}
      - {name: Cache, type: tcp, address: "127.0.0.1:1", interval: 100ms, send: hidden-send, expect: {reply_contains: PONG}}
  - id: globex
    name: Globex
    checks: [{name: Theirs, url: "https://globex.example.com/", paused: true}]
`

type site struct {
	*testing.T
	node *cluster.Node
	srv  *server
	url  string
	ids  map[string]string
}

// newSite starts a real single node with these people: root (platform admin),
// ana (admin of acme), vic (viewer of acme), glo (admin of globex), off (disabled).
func newSite(t *testing.T, opt Options) *site {
	t.Helper()
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		user, pass, _ := r.BasicAuth()
		json.NewEncoder(w).Encode(map[string]string{"all": strings.Join([]string{user, pass, r.URL.RawQuery, string(body), r.Header.Get("X-Literal"), r.Header.Get("Authorization")}, " ")})
	}))
	t.Cleanup(echo.Close)
	dir, err := os.MkdirTemp("", "wp") // short, because of the socket in it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := cluster.Init(dir, "master", cluster.NetworkSingle, cluster.Public{}); err != nil {
		t.Fatal(err)
	}
	timing := cluster.DefaultTiming()
	timing.Election, timing.Lease, timing.Commit, timing.Judge, timing.Heartbeat = 200*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond
	n, err := cluster.Open(cluster.Options{Dir: dir, Version: "test", Timing: timing, Transport: silent{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- n.Run(ctx) }()
	go n.Admin(ctx, Local(n, "test"))
	t.Cleanup(func() { cancel(); <-done })
	soon, end := context.WithTimeout(ctx, 20*time.Second)
	t.Cleanup(end)
	if err := n.Apply(soon, []byte(strings.ReplaceAll(secrets, "ECHO", echo.URL))); err != nil {
		t.Fatal(err)
	}
	for _, u := range []cluster.UserRequest{{Name: "root", Org: config.PlatformOrg}, {Name: "ana", Org: "acme", Role: state.Admin}, {Name: "vic", Org: "acme", Role: state.Viewer},
		{Name: "glo", Org: "globex", Role: state.Admin}, {Name: "off", Org: "acme", Role: state.Admin}} {
		u.Password = word
		if err := cluster.Call(dir, "/user/add", u, nil); err != nil {
			t.Fatal(err)
		}
	}
	s := &site{T: t, node: n, srv: newServer(n, opt, ctx.Done()), ids: map[string]string{}}
	for _, u := range n.Users(config.PlatformOrg) {
		s.ids[u.Name] = u.ID
	}
	web := httptest.NewServer(s.srv)
	t.Cleanup(web.Close)
	s.url = web.URL
	return s
}

type silent struct{}

func (silent) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// browser is somebody's browser.
type browser struct {
	*site
	cookies map[string]string
}

func (s *site) nobody() *browser { return &browser{s, map[string]string{}} }

type answer struct {
	status int
	header http.Header
	body   string
}

func (p *browser) send(method, path, body string, change ...func(*http.Request)) answer {
	p.Helper()
	r, err := http.NewRequest(method, p.url+path, strings.NewReader(body))
	if err != nil {
		p.Fatal(err)
	}
	if method != "GET" {
		r.Header.Set("Origin", p.url)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range p.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for _, f := range change {
		f(r)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		p.Fatal(err)
	}
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		p.cookies[c.Name] = c.Value
		if c.MaxAge < 0 {
			delete(p.cookies, c.Name)
		}
	}
	b, _ := io.ReadAll(res.Body)
	return answer{res.StatusCode, res.Header, string(b)}
}

func (s *site) as(name string) *browser {
	s.Helper()
	p := s.nobody()
	if a := p.send("POST", "/api/sign-in", fmt.Sprintf(`{"name": %q, "password": %q}`, name, word)); a.status != 200 {
		s.Fatalf("%s cannot sign in: %+v", name, a)
	}
	return p
}

func (s *site) disable(name string) {
	s.Helper()
	root := s.as("root")
	if a := root.send("PUT", "/api/organizations/_platform/members/"+s.ids[name], `{"disabled": true}`); a.status != 204 {
		s.Fatalf("cannot disable %s: %+v", name, a)
	}
}

func TestOnlyOnThisMachine(t *testing.T) {
	for address, want := range map[string]string{
		"127.0.0.1:8080": "127.0.0.1:8080", "localhost:80": "127.0.0.1:80", "127.0.0.9:1": "127.0.0.9:1", "[::1]:8080": "[::1]:8080",
		":8080": "", "0.0.0.0:8080": "", "[::]:8080": "", "10.0.0.1:8080": "", "192.168.1.5:80": "", "example.com:80": "", "8080": "", "": "", "localhost.example.com:80": "", "[fe80::1%lo0]:80": "",
	} {
		got, err := loopback(address)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", address, got, err)
		}
	}
	for external, want := range map[string]string{
		"": "", "https://Ping.example.com": "https://ping.example.com", "https://ping.example.com:443/": "https://ping.example.com", "https://ping.example.com:8443": "https://ping.example.com:8443",
		"http://ping.example.com": "error", "ping.example.com": "error", "https://ping.example.com/path": "error", "https://user@ping.example.com": "error", "https://": "error",
	} {
		got, err := origin(external)
		if (err != nil) != (want == "error") || err == nil && got != want {
			t.Errorf("%q: %q, %v", external, got, err)
		}
	}
}

// Every route is tried by everybody who must not use it, and by those who may.
func TestWhoMayUseEachRoute(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{Version: "test"})
	people := map[string]*browser{"nobody": s.nobody(), "forged": s.nobody()}
	for _, name := range []string{"root", "ana", "vic", "glo", "off"} {
		people[name] = s.as(name)
	}
	people["forged"].cookies[s.srv.sessions.name] = "not-a-session"
	s.disable("off")
	for _, rt := range s.srv.list() {
		method, path, _ := strings.Cut(rt.pattern, " ")
		if strings.HasSuffix(path, "/events") {
			continue // see TestLiveUpdates
		}
		for _, org := range []string{"acme", config.PlatformOrg, "nowhere"} {
			if !strings.Contains(path, "{org}") && org != "acme" {
				continue
			}
			url := strings.NewReplacer("{org}", org, "{check}", "shop", "{user}", "u999", "{invitation}", "none").Replace(path)
			for name, p := range people {
				want := 0 // anything that is not about permission
				switch {
				case rt.need == anybody:
				case name == "nobody" || name == "forged" || name == "off":
					want = 401
				case rt.need == person:
				case org == "nowhere", name == "glo", org == config.PlatformOrg && (name != "root" || !rt.platform):
					want = 404
				case rt.need == admin && name == "vic":
					want = 403
				}
				if rt.pattern == "POST /api/sign-out" {
					continue // would end the session that the others need
				}
				a := p.send(method, url, `{"unknown field": 1}`)
				if want != 0 && a.status != want || want == 0 && (a.status == 403 || a.status == 401 || a.status == 404) {
					t.Errorf("%s %s as %s: status %d, want %d: %s", method, url, name, a.status, want, a.body)
				}
				if want != 0 && !strings.HasPrefix(a.body, `{"error":`) {
					t.Errorf("%s %s as %s shows %s", method, url, name, a.body)
				}
			}
		}
	}
}

// What the routes do cannot be extended by what is in a request.
func TestAdminsStayInTheirOrganization(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{})
	ana, glo, root := s.as("ana"), s.as("glo"), s.as("root")
	for _, tc := range []struct {
		who          *browser
		method, path string
		body         string
		want         int
	}{
		{ana, "POST", "acme/edit", `{"org": "globex", "name": "Taken over"}`, 204}, // changes acme
		{ana, "POST", "acme/edit", `{"limits": {"checks": 1000, "minInterval": "1s", "allowPrivate": ["0.0.0.0/0"]}}`, 404},
		{ana, "POST", "acme/edit", `{"name": "x", "limits": {"checks": 1000, "minInterval": "1s"}}`, 404},
		{ana, "POST", "acme/edit", `{"org": "new", "create": "New"}`, 404},
		{ana, "POST", "acme/invitations", `{"role": "admin", "note": "Neo"}`, 200},
		{ana, "POST", "acme/invitations", `{"role": "owner", "note": "Neo"}`, 422},
		{ana, "PUT", "acme/members/" + s.ids["glo"], `{"role": "viewer"}`, 422}, // not a member here
		{ana, "PUT", "acme/members/" + s.ids["root"], `{"role": "viewer"}`, 422},
		{ana, "DELETE", "acme/members/" + s.ids["ana"], ``, 422},
		{ana, "PUT", "acme/members/" + s.ids["vic"], `{"role": "admin"}`, 204},
		{root, "POST", "_platform/edit", `{"org": "acme", "name": "x"}`, 400},
		{root, "POST", "_platform/edit", `{"org": "third", "create": "Third", "limits": {"checks": 5, "minInterval": "1m"}}`, 204},
		{root, "GET", "third/overview", ``, 200},
		{root, "POST", "acme/edit", `{"limits": {"checks": 40, "minInterval": "", "allowPrivate": ["127.0.0.0/8"]}}`, 422}, // checks run more often
		{root, "DELETE", "_platform/members/" + s.ids["root"], ``, 422},
		{glo, "GET", "globex/checks/shop", ``, 404},
		{glo, "GET", "globex/checks/shop/form", ``, 404},
	} {
		if a := tc.who.send(tc.method, "/api/organizations/"+tc.path, tc.body); a.status != tc.want {
			t.Errorf("%s %s %s: %d %s", tc.method, tc.path, tc.body, a.status, a.body)
		}
	}
	cfg := s.node.Config()
	if cfg.Org("globex").Name != "Globex" || cfg.Org("acme").Name != "Taken over" || cfg.Org("acme").Limits.Checks == 1000 {
		t.Errorf("acme %+v, globex %+v", cfg.Org("acme"), cfg.Org("globex"))
	}
}

func TestRequestsFromOtherSites(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{External: "https://ping.example.com"})
	ana := s.as("ana")
	host := func(name string) func(*http.Request) { return func(r *http.Request) { r.Host = name } }
	header := func(name, value string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set(name, value); r.Header.Del("Drop") }
	}
	const read, change = "/api/organizations/acme/overview", "/api/organizations/acme/edit"
	port := s.url[strings.LastIndex(s.url, ":"):]
	for _, tc := range []struct {
		name, method, path string
		change             func(*http.Request)
		want               int
	}{
		{"as usual", "GET", read, host("127.0.0.1" + port), 200},
		{"through a tunnel with another port", "GET", "/", host("localhost:9999"), 200},
		{"IPv6", "GET", "/", host("[::1]:8080"), 200},
		{"the reverse proxy", "GET", "/", host("ping.example.com"), 200},
		{"a name that now has our address", "GET", read, host("evil.example.com" + port), 421},
		{"that name for a page", "GET", "/", host("evil.example.com"), 421},
		{"a name that looks like ours", "GET", "/", host("127.0.0.1.example.com"), 421},
		{"no name", "GET", "/", host(" "), 421},
		{"another site reads", "GET", read, header("Sec-Fetch-Site", "cross-site"), 403},
		{"another port reads", "GET", read, header("Sec-Fetch-Site", "same-site"), 403},
		{"another site changes", "POST", change, header("Origin", "https://evil.example.com"), 403},
		{"another port changes", "POST", change, header("Origin", "http://127.0.0.1:1"), 403},
		{"no origin", "POST", change, header("Origin", ""), 403},
		{"a sandboxed page", "POST", change, header("Origin", "null"), 403},
		{"our own page", "POST", change, header("Origin", s.url), 204},
		{"another method", "PATCH", change, header("Origin", s.url), 404},
		{"a page with POST", "POST", "/", header("Origin", s.url), 405},
	} {
		a := ana.send(tc.method, tc.path, `{"name": "Acme"}`, tc.change)
		if a.status != tc.want {
			t.Errorf("%s: %d %s", tc.name, a.status, a.body)
		}
		for name, want := range map[string]string{"Content-Security-Policy": "default-src 'none'", "X-Content-Type-Options": "nosniff", "Cross-Origin-Resource-Policy": "same-origin"} {
			if !strings.Contains(a.header.Get(name), want) {
				t.Errorf("%s: %s is %q", tc.name, name, a.header.Get(name))
			}
		}
		if a.header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: other sites may read this", tc.name)
		}
	}
	big := ana.send("POST", change, `{"name": "`+strings.Repeat("x", maxRequest)+`"}`)
	if big.status != 400 {
		t.Errorf("a huge request: %d", big.status)
	}
}

// Nothing secret reaches a browser, wherever it turns up.
func TestSecretsStayOnTheServer(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{})
	root, ana := s.as("root"), s.as("ana")
	invited := ana.send("POST", "/api/organizations/acme/invitations", `{"role": "viewer", "note": "Neo"}`)
	var link struct{ Token string }
	json.Unmarshal([]byte(invited.body), &link)
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) { // each target repeats what it got
		a := ana.send("GET", "/api/organizations/acme/overview", "")
		if strings.Count(a.body, "[hidden]") >= 3 && strings.Contains(a.body, `"state":"down"`) {
			break
		} else if time.Now().After(end) {
			t.Fatalf("no incident: %s", a.body)
		}
	}
	shown := map[string]string{}
	for _, p := range []*browser{root, ana} {
		for _, rt := range s.srv.list() {
			method, path, _ := strings.Cut(rt.pattern, " ")
			if method != "GET" || strings.HasSuffix(path, "/events") {
				continue
			}
			for _, org := range []string{"acme", config.PlatformOrg} {
				for _, check := range []string{"shop", "login", "bearer", "cache"} {
					url := strings.NewReplacer("{org}", org, "{check}", check).Replace(path)
					if a := p.send(method, url, ""); a.status == 200 {
						shown[url] = a.body
					}
				}
			}
		}
	}
	for _, check := range []string{"shop", "login", "bearer", "cache"} {
		form := shown["/api/organizations/acme/checks/"+check+"/form"]
		a := ana.send("POST", "/api/organizations/acme/test", form)
		if a.status != 200 || !strings.Contains(a.body, `"failure":"down"`) {
			t.Errorf("test of %s: %d %s", check, a.status, a.body)
		}
		shown["test "+check] = a.body
		shown["save "+check] = ana.send("POST", "/api/organizations/acme/edit", `{"check": `+form+`}`).body
		shown["mistake "+check] = ana.send("POST", "/api/organizations/acme/edit", `{"check": `+strings.Replace(form, `"timeout":""`, `"timeout":"1h"`, 1)+`}`).body
	}
	if len(shown) < 20 {
		t.Errorf("only looked at %v", slices.Collect(maps.Keys(shown)))
	}
	for url, body := range shown {
		for _, secret := range []string{"hidden-", "argon2id", link.Token, "hooks.slack.com", "private-query"} {
			if secret == "private-query" && strings.HasSuffix(url, "/form") {
				continue // people who may change an address have to see all of it
			}
			if i := strings.Index(body, secret); i >= 0 {
				t.Errorf("%s shows %q: ...%s", url, secret, body[max(i-80, 0):min(i+80, len(body))])
			}
		}
	}
	if s := shown["/api/organizations/acme/settings"]; !strings.Contains(s, `"secrets":["api_token","unused"]`) || !strings.Contains(s, `{"name":"phones","type":"telegram","chat":"-100200"}`) {
		t.Errorf("settings: %s", shown["/api/organizations/acme/settings"])
	}
	if c := s.node.Config().Org("acme").Checks[0]; c.Request.Headers["Authorization"] != "Bearer hidden-secret" {
		t.Errorf("saving a form without its secrets lost them: %+v", c.Request)
	}
}

func TestSigningIn(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{External: "https://ping.example.com"})
	try := func(p *browser, name, pass string, change ...func(*http.Request)) answer {
		return p.send("POST", "/api/sign-in", fmt.Sprintf(`{"name": %q, "password": %q}`, name, pass), change...)
	}
	s.disable("off")
	unknown, wrong, off := try(s.nobody(), "nobody-here", word), try(s.nobody(), "ana", "wrong password"), try(s.nobody(), "off", word)
	if unknown.status != 422 || unknown.body != wrong.body || unknown.status != wrong.status || off.body != wrong.body || off.status != wrong.status {
		t.Errorf("the answers differ: %+v, %+v, %+v", unknown, wrong, off)
	}

	p := s.nobody()
	a := try(p, "ana", word)
	c := a.header.Values("Set-Cookie")
	if len(c) != 2 || !strings.Contains(c[1], "HttpOnly") || !strings.Contains(c[1], "SameSite=Strict") || strings.Contains(c[1], "Secure") {
		t.Errorf("cookies %q", c)
	}
	before := maps.Clone(p.cookies)
	if a := p.send("GET", "/api/me", ""); !strings.Contains(a.body, `"organizations":[{"id":"acme","name":"Acme Retail","role":"admin"}]`) {
		t.Errorf("about ana: %s", a.body)
	}
	try(p, "ana", word)
	if stolen := (&browser{s, before}).send("GET", "/api/organizations/acme/nodes", ""); stolen.status != 401 {
		t.Error("signing in again must end the session that this browser had")
	}
	token := p.cookies[s.srv.sessions.name]
	if p.send("POST", "/api/sign-out", "").status != 204 || p.cookies[s.srv.sessions.name] != "" {
		t.Error("cannot sign out")
	}
	if _, _, err := s.srv.sessions.find(token); err == nil {
		t.Error("the session goes on without its cookie")
	}
	for k := range s.srv.sessions.all {
		if strings.Contains(fmt.Sprintf("%s", k), token[:10]) {
			t.Error("tokens are stored as they are")
		}
	}

	proxy := func(from string) func(*http.Request) {
		return func(r *http.Request) {
			r.Host = "ping.example.com"
			r.Header.Set("Origin", "https://ping.example.com")
			r.Header.Set("X-Forwarded-For", "1.1.1.1, "+from)
		}
	}
	a = try(s.nobody(), "ana", word, proxy("203.0.113.5"))
	if c := a.header.Values("Set-Cookie"); a.status != 200 || len(c) != 2 || !strings.HasPrefix(c[1], "__Host-") || !strings.Contains(c[1], "Secure") {
		t.Errorf("over HTTPS: %+v", a)
	}

	// Sessions end after 12 hours.
	p = s.as("vic")
	s.srv.sessions.now = func() time.Time { return time.Now().Add(sessionLife + time.Second) }
	if a := p.send("GET", "/api/organizations/acme/nodes", ""); a.status != 401 {
		t.Errorf("after 12 hours: %d", a.status)
	}
	s.srv.sessions.now = time.Now
}

// Guessing is slow, and somebody who guesses does not lock the owner out.
func TestGuessingPasswords(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{External: "https://ping.example.com"})
	now := time.Now()
	for _, l := range []*limit.Limiter{s.srv.sessions.address, s.srv.sessions.account, s.srv.sessions.everywhere, s.srv.sessions.device} {
		l.Now = func() time.Time { return now } // nothing comes back while the test runs
	}
	from := func(ip string) func(*http.Request) {
		return func(r *http.Request) {
			r.Host = "ping.example.com"
			r.Header.Set("Origin", "https://ping.example.com")
			r.Header.Set("X-Forwarded-For", ip)
		}
	}
	try := func(p *browser, name, pass, ip string) int {
		return p.send("POST", "/api/sign-in", fmt.Sprintf(`{"name": %q, "password": %q}`, name, pass), from(ip)).status
	}
	known := s.nobody()
	if try(known, "ana", word, "198.51.100.1") != 200 {
		t.Fatal("cannot sign in")
	}
	count := func(name string, tries int, ip func(int) string) (checked int) {
		for i := range tries {
			if try(s.nobody(), name, "wrong password", ip(i)) != 429 {
				checked++
			}
		}
		return checked
	}
	if n := count("ana", 15, func(int) string { return "203.0.113.5" }); n != 10 {
		t.Errorf("%d guesses for one account from one address", n)
	}
	if try(s.nobody(), "ana", word, "203.0.113.5") != 429 {
		t.Error("the right password must not tell that it is right")
	}
	if try(s.nobody(), "ana", word, "198.51.100.2") != 200 {
		t.Error("the owner is locked out everywhere")
	}
	if n := count("someone", 60, func(i int) string { return fmt.Sprintf("192.0.2.%d", i) }); n != 50 {
		t.Errorf("%d guesses for one account from many addresses", n)
	}
	count("ana", 60, func(i int) string { return fmt.Sprintf("192.0.2.%d", i) })
	if try(s.nobody(), "ana", word, "198.51.100.3") != 429 || try(known, "ana", word, "198.51.100.1") != 200 {
		t.Error("a browser that signed in before must keep its own tries")
	}
	known.cookies["__Host-"+s.srv.sessions.name+"-device"] = "forged." + strings.Repeat("0", 64)
	if try(known, "ana", word, "198.51.100.1") != 429 {
		t.Error("anybody can pretend to be a known browser")
	}
	names := 0
	for i := range 40 {
		if try(s.nobody(), fmt.Sprintf("name%d", i), "wrong password", "203.0.113.77") != 429 {
			names++
		}
	}
	if names != 30 {
		t.Errorf("%d guesses with many names from one address", names)
	}
}

func TestInvitationsAndPasswords(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{})
	ana := s.as("ana")
	var link struct{ Token string }
	json.Unmarshal([]byte(ana.send("POST", "/api/organizations/acme/invitations", `{"role": "viewer", "note": "Neo"}`).body), &link)
	neo := s.nobody()
	if a := neo.send("POST", "/api/invitation", `{"token": "`+link.Token+`"}`); a.status != 200 || !strings.Contains(a.body, `"Acme Retail"`) {
		t.Errorf("the invitation: %+v", a)
	}
	if a := neo.send("POST", "/api/invitation/accept", `{"token": "`+link.Token+`", "name": "neo", "password": "short"}`); a.status != 422 || !strings.Contains(a.body, "at least 12") {
		t.Errorf("a short password: %+v", a)
	}
	if a := neo.send("POST", "/api/invitation/accept", `{"token": "`+link.Token+`", "name": "Neo", "password": "`+word+`"}`); a.status != 200 || !strings.Contains(a.body, `"role":"viewer"`) {
		t.Errorf("accept: %+v", a)
	}
	if a := s.nobody().send("POST", "/api/invitation", `{"token": "`+link.Token+`"}`); a.status != 422 {
		t.Errorf("a used invitation: %+v", a)
	}
	if a := neo.send("GET", "/api/organizations/acme/overview", ""); a.status != 200 {
		t.Errorf("after joining: %+v", a)
	}
	other := s.as("neo")
	if a := neo.send("POST", "/api/password", `{"current": "wrong", "new": "another good one"}`); a.status != 422 {
		t.Errorf("without the current password: %+v", a)
	}
	if a := neo.send("POST", "/api/password", `{"current": "`+word+`", "new": "another good one"}`); a.status != 200 {
		t.Errorf("a new password: %+v", a)
	}
	if neo.send("GET", "/api/organizations/acme/overview", "").status != 200 || other.send("GET", "/api/organizations/acme/overview", "").status != 401 {
		t.Error("a new password must end all sessions but this one")
	}
	guesses := 0
	for range 30 {
		if s.nobody().send("POST", "/api/invitation", `{"token": "guess"}`).status != 429 {
			guesses++
		}
	}
	if guesses != 18 { // two were used up above
		t.Errorf("%d guesses", guesses)
	}
}

func TestLiveUpdates(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{})
	open := func(p *browser) (*http.Response, chan string) {
		r, _ := http.NewRequest("GET", p.url+"/api/organizations/acme/events", nil)
		for name, value := range p.cookies {
			r.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		events := make(chan string, 100)
		go func() {
			defer close(events)
			for in := bufio.NewScanner(res.Body); in.Scan(); {
				if what, ok := strings.CutPrefix(in.Text(), "event: "); ok {
					events <- what
				}
			}
		}()
		return res, events
	}
	wait := func(events chan string, want string, within time.Duration) {
		t.Helper()
		start, seen := time.Now(), ""
		for end := time.After(within); ; {
			select {
			case got, ok := <-events:
				seen += fmt.Sprintf(" %s after %.1fs", got, time.Since(start).Seconds())
				if got == want {
					return
				} else if !ok {
					t.Fatalf("ended before %q", want)
				} else if want == "results" && got == "state" { // pages load the results then, too
					end = time.After(within)
				}
			case <-end:
				t.Fatalf("no %q within %s, but%s", want, within, seen)
			}
		}
	}
	for name, want := range map[string]int{"glo": 404, "nobody": 401} {
		p := s.nobody()
		if name != "nobody" {
			p = s.as(name)
		}
		if res, _ := open(p); res.StatusCode != want {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	vic, ana := s.as("vic"), s.as("ana")
	_, events := open(vic)
	wait(events, "ready", time.Second)
	ana.send("POST", "/api/organizations/acme/edit", `{"name": "New"}`)
	wait(events, "state", 3*time.Second)
	wait(events, "results", tellEvery+3*time.Second)
	if a := ana.send("PUT", "/api/organizations/acme/members/"+s.ids["vic"], `{"role": "viewer", "disabled": true}`); a.status != 204 {
		t.Fatal(a)
	}
	wait(events, "ended", 3*time.Second)
	if _, more := <-events; more {
		t.Error("the stream goes on")
	}
	for range ownStreams {
		if res, _ := open(ana); res.StatusCode != 200 {
			t.Fatalf("status %d", res.StatusCode)
		}
	}
	if res, _ := open(ana); res.StatusCode != 503 {
		t.Errorf("one more than allowed: %d", res.StatusCode)
	}
	if res, _ := open(s.as("root")); res.StatusCode != 200 {
		t.Errorf("one person's pages keep others out: %d", res.StatusCode)
	}
}

func TestCrowd(t *testing.T) {
	c := newCrowd(5, 2)
	enter := func(key string, want bool) func() {
		t.Helper()
		leave, ok := c.enter(key)
		if ok != want {
			t.Errorf("%s: %v", key, ok)
		}
		return leave
	}
	leave := enter("a", true)
	enter("a", true)
	enter("a", false)
	enter("b", true)
	enter("b", true)
	enter("c", true)
	enter("d", false)
	leave()
	enter("d", true)
	if c.all != 5 || c.of["a"] != 1 {
		t.Errorf("%+v", c)
	}
}

// One person in several organizations, as the pages and as anybody with curl.
func TestSeveralOrganizations(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{})
	root, ana, vic := s.as("root"), s.as("ana"), s.as("vic")
	try := func(who *browser, method, path, body string, want int) answer {
		t.Helper()
		a := who.send(method, "/api/organizations/"+path, body)
		if a.status != want {
			t.Errorf("%s %s %s: %d %s", method, path, body, a.status, a.body)
		}
		return a
	}
	orgs := func(who *browser, want string) {
		t.Helper()
		var me struct{ Organizations []struct{ ID, Role string } }
		json.Unmarshal([]byte(who.send("GET", "/api/me", "").body), &me)
		if got := fmt.Sprint(me.Organizations); got != want {
			t.Errorf("sees %s, want %s", got, want)
		}
	}
	orgs(vic, "[{acme viewer}]")
	try(vic, "GET", "globex/overview", "", 404)

	// Only platform admins, and others cannot use it to find out who exists.
	yes, no := try(ana, "PUT", "acme/members/"+s.ids["glo"], `{"role": "viewer", "grant": true}`, 403), try(ana, "PUT", "acme/members/u999", `{"role": "viewer", "grant": true}`, 403)
	if yes.body != no.body {
		t.Errorf("%s differs from %s", yes.body, no.body)
	}
	try(ana, "PUT", "globex/members/"+s.ids["ana"], `{"role": "admin", "grant": true}`, 404)
	try(root, "PUT", "globex/members/"+s.ids["vic"], `{"grant": true}`, 422)
	try(root, "PUT", "_platform/members/"+s.ids["vic"], `{"role": "admin", "grant": true}`, 422)
	try(root, "PUT", "globex/members/"+s.ids["vic"], `{"role": "admin", "grant": true}`, 204)

	orgs(vic, "[{acme viewer} {globex admin}]") // without signing in again
	try(vic, "POST", "globex/edit", `{"name": "Globex Two"}`, 204)
	try(vic, "POST", "acme/edit", `{"name": "Mine"}`, 403)
	try(vic, "GET", "acme/overview", "", 200)
	if a := try(vic, "GET", "globex/audit", "", 200); !strings.Contains(a.body, "gave vic access as admin") {
		t.Errorf("audit log: %s", a.body)
	}

	// An invitation from there also works for somebody with an account, but only once.
	var link struct{ Token string }
	json.Unmarshal([]byte(try(vic, "POST", "globex/invitations", `{"role": "viewer", "note": "Ana"}`, 200).body), &link)
	join := `{"token": "` + link.Token + `", "signedIn": true}`
	if a := s.nobody().send("POST", "/api/invitation/accept", join); a.status != 401 {
		t.Errorf("signed out: %+v", a)
	}
	if a := s.as("ana").send("POST", "/api/invitation/accept", join); a.status != 200 || !strings.Contains(a.body, "Globex Two") {
		t.Errorf("signed in: %+v", a)
	}
	orgs(ana, "[{acme admin} {globex viewer}]")

	// A link that is still open ends with the rights of whoever made it.
	json.Unmarshal([]byte(try(vic, "POST", "globex/invitations", `{"role": "admin", "note": "me"}`, 200).body), &link)
	try(root, "DELETE", "globex/members/"+s.ids["vic"], "", 204)
	orgs(vic, "[{acme viewer}]")
	try(vic, "GET", "globex/overview", "", 404)
	try(vic, "GET", "acme/overview", "", 200)
	if a := vic.send("POST", "/api/invitation/accept", `{"token": "`+link.Token+`", "signedIn": true}`); a.status != 422 {
		t.Errorf("came back with an own link: %+v", a)
	}
}

func TestTooManyChanges(t *testing.T) {
	t.Parallel()
	s := newSite(t, Options{})
	now := time.Now()
	s.srv.changes.Now = func() time.Time { return now }
	ana, saved := s.as("ana"), 0
	for ana.send("POST", "/api/organizations/acme/edit", `{"name": "Again"}`).status == 204 && saved < 100 {
		saved++
	}
	if saved != 60 {
		t.Errorf("%d changes", saved)
	}
	if a := ana.send("GET", "/api/organizations/acme/overview", ""); a.status != 200 {
		t.Errorf("looking at it: %+v", a)
	}
	if a := s.as("glo").send("POST", "/api/organizations/globex/edit", `{"name": "Mine"}`); a.status != 204 {
		t.Errorf("somebody else: %+v", a)
	}
}

// The command line acts as an account without its password, but only for what
// an assistant needs.
func TestLocal(t *testing.T) {
	s := newSite(t, Options{})
	local := httptest.NewServer(Local(s.node, "test"))
	defer local.Close()
	ask := func(user, method, path string) int {
		r, _ := http.NewRequest(method, local.URL+path, strings.NewReader("{}"))
		if user != "" {
			r.Header.Set(ActAs, user)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for _, rt := range s.srv.list() {
		method, path, _ := strings.Cut(rt.pattern, " ")
		path = strings.NewReplacer("{org}", "acme", "{check}", "shop", "{user}", s.ids["vic"], "{invitation}", "x").Replace(path)
		if got := ask("root", method, path); !rt.local && got != 404 && got != 405 {
			t.Errorf("%s works: %d", rt.pattern, got)
		} else if rt.local && (got == 404 || got == 405) {
			t.Errorf("%s does not work: %d", rt.pattern, got)
		}
		if !rt.local {
			continue
		}
		for _, user := range []string{"", "nobody", "off"} {
			if user == "off" && rt.need == anybody {
				s.disable("off")
			}
			if got := ask(user, method, path); got < 400 {
				t.Errorf("%s works for %q: %d", rt.pattern, user, got)
			}
		}
		if got := ask("vic", method, path); rt.need == admin && got != 403 {
			t.Errorf("%s for a viewer: %d", rt.pattern, got)
		}
		if got := ask("glo", method, path); rt.need >= viewer && got != 404 {
			t.Errorf("%s for another organization: %d", rt.pattern, got)
		}
	}
}
