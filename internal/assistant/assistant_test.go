package assistant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"wireping/internal/cluster"
	"wireping/internal/config"
	"wireping/internal/dashboard"
	"wireping/internal/state"
)

// Everything that must stay on the server contains "hidden-".
const example = `
organizations:
  - id: acme
    limits: {min_interval: 100ms}
    allow_private: [127.0.0.0/8]
    secrets: {token: hidden-secret}
    destinations: [{name: ops, type: slack, url: "https://hooks.slack.com/services/hidden-hook"}]
    alerts: [ops]
    checks:
      - {name: Shop, url: "SITE/shop", tags: [prod], interval: 100ms, retries: 0}
      - {name: Login, url: "SITE/down", interval: 100ms, retries: 0, request: {headers: {X-Key: "hidden-header"}, bearer_token: "${secret:token}"}}
  - id: globex
    checks: [{name: Theirs, url: "https://globex.example.com/", paused: true}]
`

type lab struct {
	*testing.T
	dir  string
	site string
	node *cluster.Node
	got  chan http.Header // of requests to /elsewhere
}

type silent struct{}

func (silent) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// newLab starts a real single node. Its accounts are ann (admin of acme), vic
// (viewer of acme) and two (viewer of acme, admin of globex).
func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{T: t, got: make(chan http.Header, 10)}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			w.WriteHeader(500)
		case "/elsewhere":
			l.got <- r.Header
		}
	}))
	t.Cleanup(site.Close)
	l.site = site.URL
	var err error
	if l.dir, err = os.MkdirTemp("", "wp"); err != nil { // short, because of the socket in it
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(l.dir) })
	if err := cluster.Init(l.dir, "master", cluster.NetworkSingle, cluster.Public{}); err != nil {
		t.Fatal(err)
	}
	timing := cluster.DefaultTiming()
	timing.Election, timing.Lease, timing.Commit, timing.Judge, timing.Heartbeat = 200*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond
	if l.node, err = cluster.Open(cluster.Options{Dir: l.dir, Version: "test", Timing: timing, Transport: silent{}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.node.Run(ctx) }()
	go l.node.Admin(ctx, dashboard.Local(l.node, "test"))
	t.Cleanup(func() { cancel(); <-done })
	soon, end := context.WithTimeout(ctx, 20*time.Second)
	defer end()
	if err := l.node.Apply(soon, []byte(strings.ReplaceAll(example, "SITE", site.URL))); err != nil {
		t.Fatal(err)
	}
	l.user("add", cluster.UserRequest{Name: "ann", Password: "correct horse battery", Org: "acme", Role: state.Admin})
	l.user("add", cluster.UserRequest{Name: "vic", Password: "correct horse battery", Org: "acme", Role: state.Viewer})
	l.user("add", cluster.UserRequest{Name: "two", Password: "correct horse battery", Org: "acme", Role: state.Viewer})
	l.user("grant", cluster.UserRequest{Name: "two", Org: "globex", Role: state.Admin})
	return l
}

func (l *lab) user(what string, r cluster.UserRequest) {
	l.Helper()
	if err := cluster.Call(l.dir, "/user/"+what, r, nil); err != nil {
		l.Fatal(err)
	}
}

type session struct {
	*lab
	*mcp.ClientSession
}

func (l *lab) as(name string) *session {
	l.Helper()
	s, err := New(l.Context(), &Client{cluster.Client(l.dir, time.Minute), name}, "test")
	if err != nil {
		l.Fatal(err)
	}
	here, there := mcp.NewInMemoryTransports()
	if _, err := s.Connect(l.Context(), there, nil); err != nil {
		l.Fatal(err)
	}
	c, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(l.Context(), here, nil)
	if err != nil {
		l.Fatal(err)
	}
	l.Cleanup(func() { c.Close() })
	return &session{l, c}
}

// use calls a tool, and returns what an assistant reads and whether it worked.
func (s *session) use(tool string, args map[string]any) (string, bool) {
	s.Helper()
	res, err := s.CallTool(s.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return err.Error(), false
	}
	var text []string
	for _, c := range res.Content {
		text = append(text, c.(*mcp.TextContent).Text)
	}
	return strings.Join(text, "\n"), !res.IsError
}

func (s *session) works(tool string, args map[string]any, want ...string) string {
	s.Helper()
	text, ok := s.use(tool, args)
	if !ok {
		s.Fatalf("%s %v: %s", tool, args, text)
	}
	for _, w := range want {
		if !strings.Contains(text, w) {
			s.Errorf("%s %v: no %q in %s", tool, args, w, text)
		}
	}
	if strings.Contains(text, "hidden-") {
		s.Errorf("%s %v shows a secret: %s", tool, args, text)
	}
	return text
}

func (s *session) refused(tool string, args map[string]any, want string) {
	s.Helper()
	if text, ok := s.use(tool, args); ok || !strings.Contains(text, want) {
		s.Errorf("%s %v: got %v %s, want a refusal with %q", tool, args, ok, text, want)
	}
}

func (s *session) until(tool string, args map[string]any, want string) {
	s.Helper()
	text := ""
	for range 200 {
		if text, _ = s.use(tool, args); strings.Contains(text, want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.Fatalf("%s %v: never %q, but %s", tool, args, want, text)
}

func (s *session) tools() (out []string) {
	s.Helper()
	res, err := s.ListTools(s.Context(), nil)
	if err != nil {
		s.Fatal(err)
	}
	for _, t := range res.Tools {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return out
}

func TestLooking(t *testing.T) {
	l := newLab(t)
	vic := l.as("vic")
	if got := strings.Join(vic.tools(), " "); got != "get_check list_checks list_incidents list_nodes list_organizations" {
		t.Errorf("a viewer has the tools %s", got)
	}
	vic.until("list_checks", nil, `"state":"down"`)
	vic.works("list_organizations", nil, `"account":"vic"`, `"id":"acme"`, `"role":"viewer"`)
	vic.until("list_checks", nil, `"uptime_percent":0`) // answers are kept for a moment
	vic.works("list_checks", nil, `"id":"shop"`, `"id":"login"`, `"uptime_percent":100`)
	if text := vic.works("list_checks", map[string]any{"tag": "prod"}); strings.Contains(text, "login") {
		t.Errorf("not only the tag: %s", text)
	}
	if text := vic.works("list_checks", map[string]any{"only_problems": true}, "login"); strings.Contains(text, "shop") {
		t.Errorf("not only problems: %s", text)
	}
	vic.works("get_check", map[string]any{"check": "login", "history": true}, "status 500", `"alerts_go_to":["ops"]`, `"history":[{"from":"20`)
	if text := vic.works("get_check", map[string]any{"check": "shop", "range": "365d"}, `"incidents":[]`); strings.Contains(text, "history") {
		t.Errorf("history without asking: %s", text)
	}
	vic.works("list_incidents", nil, `"check":"login"`, `"kind":"down"`)
	vic.works("list_nodes", nil, `"name":"master"`, `"role":"leader"`, `"state":"online"`)

	vic.refused("get_check", map[string]any{"check": "nothing"}, "not found")
	vic.refused("get_check", map[string]any{"check": "../overview"}, "not found")
	vic.refused("get_check", map[string]any{"check": "shop", "range": "9y"}, "unknown range")
	vic.refused("list_checks", map[string]any{"organization": "globex"}, "no such organization")
	vic.refused("list_checks", map[string]any{"organization": "../me"}, "no such organization")
	vic.refused("save_check", map[string]any{"check": "shop", "paused": true}, "unknown tool")
}

func TestChanging(t *testing.T) {
	l := newLab(t)
	ann := l.as("ann")
	if got := len(ann.tools()); got != 8 {
		t.Errorf("an admin has %d tools", got)
	}
	ann.works("test_check", map[string]any{"target": l.site + "/new"}, `"node":"master"`, `"ok":true`, `"http_status":200`)
	ann.works("test_check", map[string]any{"check": "login"}, `"ok":false`, "status 500")
	ann.works("save_check", map[string]any{"name": "New one", "target": l.site + "/new", "interval": "1s", "tags": []string{"prod"}}, "added")
	ann.until("get_check", map[string]any{"check": "new-one"}, `"state":"up"`)
	ann.works("save_check", map[string]any{"check": "new-one", "paused": true}, "changed")
	ann.works("get_check", map[string]any{"check": "new-one"}, `"state":"paused"`, `"interval":"1s"`, `"tags":["prod"]`)
	ann.works("remove_check", map[string]any{"check": "new-one"}, "removed")
	ann.refused("get_check", map[string]any{"check": "new-one"}, "not found")
	ann.refused("remove_check", map[string]any{"check": ""}, "say which check")
	ann.refused("save_check", map[string]any{"name": "Fast", "target": l.site, "interval": "1ms"}, "interval")
	ann.refused("save_check", map[string]any{"organization": "globex", "name": "X", "target": l.site}, "no such organization")

	var who []string
	for _, e := range l.node.Audit("acme") {
		who = append(who, e.Who+" "+e.What)
	}
	if all := strings.Join(who, "\n"); !strings.Contains(all, "ann added check new-one") || !strings.Contains(all, "ann removed check new-one") {
		t.Errorf("the audit log says: %s", all)
	}
}

// A hostile site can put instructions for an assistant into its answers.
func TestSecretsCannotBeSentElsewhere(t *testing.T) {
	l := newLab(t)
	ann := l.as("ann")
	away := l.site + "/elsewhere"
	for _, tool := range []string{"test_check", "save_check"} {
		ann.refused(tool, map[string]any{"check": "login", "target": away}, "only the dashboard can change")
		ann.refused(tool, map[string]any{"check": "login", "type": "tcp"}, "only the dashboard can change")
		ann.refused(tool, map[string]any{"name": "x", "target": away + "?k=${secret:token}"}, "can stand for a secret")
		ann.refused(tool, map[string]any{"name": "x", "type": "tcp", "target": "127.0.0.1:1", "send": "${secret:token}"}, "can stand for a secret")
	}
	ann.works("test_check", map[string]any{"check": "shop", "target": away}, `"ok":true`)
	if h := <-l.got; len(l.got) > 0 || strings.Contains(strings.Join(slices.Concat(h["X-Key"], h["Authorization"]), ""), "hidden") {
		t.Errorf("the other site got %v", h)
	}
	ann.works("save_check", map[string]any{"check": "login", "timeout": "50ms"}, "changed") // everything else can change
	form, err := l.node.Form("acme", "login")
	if err != nil || !form.BearerToken.Set || len(form.Headers) != 1 {
		t.Errorf("the saved values are gone: %+v %v", form, err)
	}
}

func TestSeveralOrganizations(t *testing.T) {
	l := newLab(t)
	two := l.as("two")
	two.refused("list_checks", nil, "say which organization, one of: acme, globex")
	two.works("list_checks", map[string]any{"organization": "globex"}, "theirs")
	two.works("save_check", map[string]any{"organization": "globex", "check": "theirs", "name": "Ours"}, "changed")
	two.refused("save_check", map[string]any{"organization": "acme", "check": "shop", "name": "Ours"}, "only an admin can do this")
	two.refused("test_check", map[string]any{"organization": "acme", "target": l.site}, "only an admin can do this")

	// Changes of the account work at once.
	l.user("revoke", cluster.UserRequest{Name: "two", Org: "globex"})
	two.works("list_checks", nil, "shop")
	two.refused("save_check", map[string]any{"organization": "globex", "check": "theirs", "name": "Mine"}, "no such organization")
	l.user("disable", cluster.UserRequest{Name: "two"})
	two.refused("list_checks", nil, "the account two is disabled")
}

func TestStarting(t *testing.T) {
	l := newLab(t)
	for user, want := range map[string]string{"nobody": "no user named", "": "no user named"} {
		if _, err := New(t.Context(), &Client{cluster.Client(l.dir, time.Minute), user}, "test"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", user, err)
		}
	}
	if _, err := New(t.Context(), &Client{cluster.Client(t.TempDir(), time.Minute), "vic"}, "test"); err == nil || !strings.HasPrefix(err.Error(), "WirePing is not running on ") {
		t.Error(err)
	}
}

// Every setting that the API hides has to count as saved.
func TestSavedValues(t *testing.T) {
	saved := config.Hidden{Set: true}
	for name, f := range map[string]*config.CheckForm{"body": {Body: saved}, "username": {Username: saved}, "password": {Password: saved}, "token": {BearerToken: saved},
		"send": {Send: saved}, "header": {Headers: []config.Header{{Name: "X"}}}, "secret in the target": {Target: "https://example.com/${secret:x}"}} {
		if !hasSaved(f) {
			t.Errorf("%s does not count", name)
		}
	}
	b, _ := json.Marshal(config.CheckForm{})
	if n := strings.Count(string(b), `"set":`); n != 5 {
		t.Errorf("a check has %d hidden values: update hasSaved", n)
	}
}
