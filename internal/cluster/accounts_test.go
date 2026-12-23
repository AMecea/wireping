package cluster

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"wireping/internal/config"
	"wireping/internal/state"
)

const secretWord = "correct horse battery"

func text(s string) *string { return &s }

func (l *lab) follower() *machine {
	leader := l.leader()
	for name, m := range l.nodes {
		if m != leader && !l.hub.cut[name] {
			return m
		}
	}
	l.Fatal("no follower")
	return nil
}

func (l *lab) signIn(n *Node, name, pass string) *state.Actor {
	l.Helper()
	a, err := n.SignIn(l.soon(), name, pass)
	if err != nil {
		l.Fatal(err)
	}
	return a
}

// People change things through any node. The leader decides whether they may.
func TestAccountsInTheCluster(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	site := newSite(t)
	if err := l.any().Apply(l.soon(), []byte(strings.Replace(string(l.configYAML(site.URL)), "interval: 200ms", "interval: 2s", 1))); err != nil {
		t.Fatal(err)
	}
	n := l.follower().node
	for _, r := range []UserRequest{{"root", secretWord, config.PlatformOrg, ""}, {"ana", secretWord, "acme", state.Admin}, {"vic", secretWord, "acme", state.Viewer}} {
		if err := n.userAdd(l.soon(), r); err != nil {
			t.Fatal(err)
		}
	}
	for r, want := range map[UserRequest]string{
		{"ana", secretWord, "acme", state.Admin}:     "already taken",
		{"Ann Lee", secretWord, "acme", state.Admin}: "a user name needs",
		{"ann", "short", "acme", state.Admin}:        "at least 12",
		{"ann", secretWord, "globex", state.Admin}:   "no such organization",
		{"ann", secretWord, "acme", "owner"}:         "must be viewer or admin",
	} {
		if err := n.userAdd(l.soon(), r); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	for name, pass := range map[string]string{"ana": "wrong", "nobody": secretWord, "": ""} {
		if _, err := n.SignIn(l.soon(), name, pass); err != ErrPassword {
			t.Errorf("%q: %v", name, err)
		}
	}
	root, ana, vic := l.signIn(n, "root", secretWord), l.signIn(n, " Ana ", secretWord), l.signIn(n, "vic", secretWord)

	rename := &config.Edit{Org: "acme", Name: text("Acme Retail")}
	limits := &config.Edit{Org: "acme", Limits: &config.LimitsEdit{Checks: 9, MinInterval: "1s", AllowPrivate: []string{"127.0.0.0/8"}}}
	for _, tc := range []struct {
		who  *state.Actor
		edit *config.Edit
		want error
	}{{vic, rename, state.ErrRole}, {&state.Actor{User: "u1"}, rename, state.ErrSignIn}, {nil, rename, state.ErrSignIn}, {ana, limits, state.ErrNoOrg}, {ana, rename, nil}, {root, limits, nil}} {
		if err := n.Edit(l.soon(), tc.who, tc.edit); err != tc.want {
			t.Errorf("%+v by %+v: %v, want %v", tc.edit, tc.who, err, tc.want)
		}
	}
	// A page can only send an edit. A result that comes with it is ignored.
	b, _ := json.Marshal(&config.Edit{Org: "acme", Name: text("Again")})
	if err := n.as(l.soon(), ana, &state.Command{Op: state.OpEdit, Edit: b, Org: "acme", Config: []byte("organizations: []"), Audit: []state.Entry{{Who: "root", What: "forged"}}}); err != nil {
		t.Error(err)
	}
	if err := n.as(l.soon(), ana, &state.Command{Op: state.OpEdit, Config: []byte("organizations: []")}); err == nil {
		t.Error("a whole configuration was accepted as an edit")
	}
	if o := n.config().Org("acme"); o == nil || o.Name != "Again" || o.Limits.Checks != 9 {
		t.Errorf("organization %+v", o)
	}

	// Many at once: each one is kept.
	errs := make(chan error, 8)
	for i := range cap(errs) {
		on := slices.Collect(maps.Values(l.nodes))[i%3].node
		go func() {
			errs <- on.Edit(l.soon(), ana, &config.Edit{Org: "acme", Secret: &config.SecretEdit{Name: "s" + string(rune('a'+i)), Value: text("top secret value")}})
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	l.eventually("all secrets are saved", func() bool { return len(n.config().Org("acme").Secrets) == 8 })

	secret, err := n.Invite(l.soon(), ana, "acme", state.Viewer, "Neo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Invite(l.soon(), ana, config.PlatformOrg, state.Admin, "Neo"); err != state.ErrNoOrg {
		t.Errorf("an admin of one organization invites a platform admin: %v", err)
	}
	if err := n.Accept(l.soon(), nil, secret, "Neo", secretWord); err != nil {
		t.Fatal(err)
	}
	neo := l.signIn(n, "neo", secretWord)
	if err := n.May(neo, "acme", state.Viewer); err != nil {
		t.Error(err)
	}
	if err := n.SetAccess(l.soon(), ana, state.Access{User: neo.User, Org: "acme", Disabled: true}); err != nil {
		t.Error(err)
	}
	for name, m := range l.nodes {
		l.eventually("the session ended on "+name, func() bool { return m.node.May(neo, "acme", state.Viewer) == state.ErrSignIn })
	}
	if _, err := n.ChangePassword(l.soon(), vic, "wrong", secretWord+"2"); err != ErrCurrent {
		t.Errorf("changed without the current password: %v", err)
	}
	if again, err := n.ChangePassword(l.soon(), vic, secretWord, secretWord+"2"); err != nil || n.May(again, "acme", state.Viewer) != nil || n.May(vic, "acme", state.Viewer) == nil {
		t.Errorf("after a new password: %v", err)
	}
	if err := n.userPassword(l.soon(), UserRequest{Name: "root", Password: secretWord + "3"}); err != nil {
		t.Error(err)
	}
	if err := n.userAccess(l.soon(), "root", true, false); err == nil {
		t.Error("disabled the last platform admin")
	}

	// The log says who did it, without anything secret.
	var log []string
	for _, e := range slices.Backward(n.Audit(config.PlatformOrg)) {
		log = append(log, e.Who+" / "+e.Org+" / "+e.What)
	}
	all := strings.Join(log, "\n")
	for _, want := range []string{"command line on " + n.id.Name + " / acme / added user ana as admin", "ana / acme / changed the name of the organization",
		"root / acme / changed the limits", "ana / acme / added secret sa", "ana / acme / invited Neo as viewer", "neo / acme / joined as viewer, invited by ana for Neo",
		"ana / acme / disabled neo", "vic / _platform / changed the own password", "command line on " + n.id.Name + " / _platform / set a new password for root"} {
		if !strings.Contains(all, want) {
			t.Errorf("not in the log: %s", want)
		}
	}
	st, err := n.Status(l.soon())
	if err != nil {
		t.Fatal(err)
	}
	status, _ := json.Marshal(st)
	users, _ := json.Marshal(n.userList())
	for _, hidden := range []string{"argon2id", secret, hashOf(secret), secretWord, "top secret value", "forged"} {
		if strings.Contains(all, hidden) || strings.Contains(string(status), hidden) || strings.Contains(string(users), hidden) {
			t.Errorf("%q can be seen", hidden)
		}
	}
	if t.Failed() {
		t.Log(all)
	}

	// Without a majority people can still sign in and look, and change nothing.
	for name := range l.nodes {
		if name != n.id.Name {
			l.nodes[name].stop()
		}
	}
	root = l.signIn(n, "root", secretWord+"3")
	if err := n.May(root, "acme", state.Admin); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := n.Edit(ctx, root, rename); err == nil || !strings.Contains(err.Error(), "no majority") {
		t.Errorf("a change without a majority: %v", err)
	}
}

// Access that changes on one node counts on the others, and after a restart.
func TestAccessToSeveralOrganizations(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	site := newSite(t)
	yaml := strings.Replace(string(l.configYAML(site.URL)), "interval: 200ms", "interval: 2s", 1) + "  - id: globex\n    name: Globex\n    checks: []\n"
	if err := l.any().Apply(l.soon(), []byte(yaml)); err != nil {
		t.Fatal(err)
	}
	here := l.leader()
	there := l.follower()
	for _, r := range []UserRequest{{"root", secretWord, config.PlatformOrg, ""}, {"vic", secretWord, "acme", state.Viewer}} {
		if err := here.node.userAdd(l.soon(), r); err != nil {
			t.Fatal(err)
		}
	}
	l.eventually("the account is there", func() bool { _, err := there.node.userNamed("vic"); return err == nil })
	vic := l.signIn(there.node, "vic", secretWord)
	can := func(acme, globex error) {
		t.Helper()
		l.eventually("access is right on the other node", func() bool {
			return there.node.May(vic, "acme", state.Admin) == acme && there.node.May(vic, "globex", state.Admin) == globex
		})
	}
	can(state.ErrRole, state.ErrNoOrg)
	for r, want := range map[UserRequest]string{
		{Name: "nobody", Org: "globex", Role: state.Viewer}:       "no user named",
		{Name: "vic", Org: "nowhere", Role: state.Viewer}:         "no such organization",
		{Name: "vic", Org: "globex"}:                              "must be viewer or admin",
		{Name: "vic", Org: config.PlatformOrg, Role: state.Admin}: "invalid request",
	} {
		if err := here.node.userGrant(l.soon(), r); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if err := here.node.userRevoke(l.soon(), UserRequest{Name: "vic", Org: "globex"}); err == nil || !strings.Contains(err.Error(), "not a member") {
		t.Errorf("not a member yet: %v", err)
	}
	if err := here.node.userGrant(l.soon(), UserRequest{Name: "vic", Org: "globex", Role: state.Admin}); err != nil {
		t.Fatal(err)
	}
	can(state.ErrRole, nil)
	// The leader decides, whatever the node of a person sends.
	if err := there.node.as(l.soon(), vic, &state.Command{Op: state.OpAccess, Access: &state.Access{User: vic.User, Org: "acme", Role: state.Admin, Grant: true}}); err != state.ErrRole && err != state.ErrNoOrg {
		t.Errorf("gave themselves access: %v", err)
	}

	there.stop()
	l.run(there)
	l.eventually("the restarted node knows vic again", func() bool {
		a, err := there.node.SignIn(l.soon(), "vic", secretWord)
		if err != nil && err != ErrStarting {
			t.Errorf("just after the start: %v", err)
		}
		vic = a
		return err == nil
	})
	can(state.ErrRole, nil)
	if err := there.node.Edit(l.soon(), vic, &config.Edit{Org: "globex", Name: text("Globex Two")}); err != nil {
		t.Error(err)
	}
	if err := here.node.userRevoke(l.soon(), UserRequest{Name: "vic", Org: "globex"}); err != nil {
		t.Fatal(err)
	}
	can(state.ErrRole, state.ErrNoOrg) // still signed in

	// Without the others, a restarted node only has old accounts.
	for _, m := range l.nodes {
		m.stop()
	}
	l.run(there)
	defer there.stop()
	time.Sleep(3 * fast.Election)
	if _, err := there.node.SignIn(l.soon(), "vic", secretWord); err != ErrStarting {
		t.Errorf("signed in with old accounts: %v", err)
	}
}

// A file must not undo what people did in the dashboard, unless its author saw
// that or says so.
func TestFilesAndTheDashboard(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master")
	site := newSite(t)
	n := l.nodes["master"].node
	file := l.configYAML(site.URL)
	if err := n.Apply(l.soon(), file); err != nil {
		t.Fatal(err)
	}
	if err := n.userAdd(l.soon(), UserRequest{"root", secretWord, config.PlatformOrg, ""}); err != nil {
		t.Fatal(err)
	}
	root := l.signIn(n, "root", secretWord)
	changed := []byte(strings.Replace(string(file), "retries: 0", "retries: 1", 1))
	if err := n.Apply(l.soon(), changed); err != nil {
		t.Errorf("without changes from the dashboard, files work as before: %v", err)
	}
	if err := n.Edit(l.soon(), root, &config.Edit{Org: "acme", Name: text("From the dashboard")}); err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(l.soon(), file); err != ErrEdited {
		t.Errorf("undid a change from the dashboard: %v", err)
	}
	exported, err := n.export()
	if err != nil || strings.Contains(string(exported), "hooks.slack.com") {
		t.Fatalf("%v\n%s", err, exported)
	}
	mine := []byte(strings.Replace(string(exported), "retries: 1", "retries: 2", 1))
	if err := n.Apply(l.soon(), mine); err != nil {
		t.Fatal(err)
	}
	if o := n.config().Org("acme"); o.Name != "From the dashboard" || *o.Checks[0].Retries != 2 || o.Destination("ops").URL != "https://hooks.slack.com/ops" {
		t.Errorf("after applying an exported file: %+v", o)
	}
	if err := n.Apply(l.soon(), file); err != ErrEdited { // such as run -config after a restart
		t.Errorf("the first file still does not have the change: %v", err)
	}
	mine = []byte(strings.Replace(string(mine), "retries: 2", "retries: 3", 1))
	if err := n.Apply(l.soon(), mine); err != nil {
		t.Errorf("an exported file can be used until the next change in the dashboard: %v", err)
	}
	n.Edit(l.soon(), root, &config.Edit{Org: "acme", Name: text("Again")})
	if err := n.Apply(l.soon(), mine); err != ErrEdited {
		t.Errorf("an exported file from before the change: %v", err)
	}
	if err := n.apply(l.soon(), file, true); err != nil {
		t.Errorf("with -force: %v", err)
	}
	if err := n.Apply(l.soon(), changed); err != nil {
		t.Errorf("after -force, files rule again: %v", err)
	}
	if !n.HasUsers() || n.config().Org("acme").Name == "Again" {
		t.Error("applying a file must replace the configuration and keep the users")
	}
}

// Members of an older version would skip accounts without noticing.
func TestAccountsWaitForOldNodes(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	root := UserRequest{"root", secretWord, config.PlatformOrg, ""}
	old := l.follower()
	again := func(like string, format int) {
		old.stop()
		old.like = like
		l.run(old)
		l.eventually("the leader knows its version", func() bool {
			live, _ := l.leader().node.live(time.Now())
			return live[old.node.id.ID].Format == format
		})
	}
	again("old", 1)
	if err := l.any().userAdd(l.soon(), root); err == nil || !strings.Contains(err.Error(), "node "+old.name+" runs version test, which does not know accounts yet") {
		t.Errorf("an old node would skip this: %v", err)
	}
	l.hub.set(true, old.name)
	l.eventually("it is offline", func() bool {
		err := l.any().userAdd(l.soon(), root)
		return err != nil && strings.Contains(err.Error(), "node "+old.name+" is offline")
	})
	l.hub.set(false, old.name)
	again("", config.Format)
	l.eventually("accounts work after the update", func() bool { return l.any().userAdd(l.soon(), root) == nil })
	l.eventually("on all nodes", func() bool { return old.node.HasUsers() })

	// From now on an older version cannot join.
	command, err := l.any().Token(l.soon())
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(command)
	late := l.machine("late")
	delete(l.nodes, "late")
	if err := join(l.soon(), late.dir, args[2], args[3], "late", "v0", 1, late.port, Public{}); err == nil || !strings.Contains(err.Error(), "older version") {
		t.Errorf("an older version joined: %v", err)
	}
}

// Asked by an updated node, a leader of an older version refuses what it does
// not know.
func TestOldLeader(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	for _, m := range l.nodes {
		m.stop()
		m.like = "old"
	}
	asking := l.nodes["two"]
	asking.like = ""
	for _, m := range l.nodes {
		l.run(m)
	}
	l.eventually("the older version leads", func() bool {
		if m := l.leader(); m == asking {
			m.node.raft.LeadershipTransfer()
			return false
		}
		return true
	})
	err := asking.node.userAdd(l.soon(), UserRequest{"root", secretWord, config.PlatformOrg, ""})
	if err == nil || !strings.Contains(err.Error(), "update all nodes first") {
		t.Errorf("error %v", err)
	}
}

// Nothing that people type or receive may end up in the log of a node.
func TestSecretsAreNotLogged(t *testing.T) {
	log, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(before)
	l := newLab(t, "master")
	n := l.nodes["master"].node
	n.Apply(l.soon(), l.configYAML("https://shop.example.com"))
	if err := n.userAdd(l.soon(), UserRequest{"root", secretWord, config.PlatformOrg, ""}); err != nil {
		t.Fatal(err)
	}
	n.SignIn(l.soon(), "root", "a wrong password")
	secret, err := n.Invite(l.soon(), l.signIn(n, "root", secretWord), "acme", state.Viewer, "Neo")
	if err != nil {
		t.Fatal(err)
	}
	n.Accept(l.soon(), nil, secret, "neo", "another good password")
	b, _ := os.ReadFile(log.Name())
	if len(b) == 0 {
		t.Error("nothing was logged at all")
	}
	for _, hidden := range []string{secretWord, "a wrong password", "another good password", secret, hashOf(secret), "argon2id"} {
		if strings.Contains(string(b), hidden) {
			t.Errorf("%q is in the log", hidden)
		}
	}
}

// Trying a check reaches nothing that a saved one could not reach, and shows no
// secrets that the target repeats.
func TestTryingChecks(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two")
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"key": r.Header.Get("X-Key"), "new": r.Header.Get("X-New")})
	}))
	t.Cleanup(echo.Close)
	yaml := strings.Replace(string(l.configYAML(echo.URL)), "retries: 0", "retries: 0, request: {headers: {X-Key: hidden-header-value}}", 1)
	yaml += `  - id: closed
    checks: [{name: Site, url: "https://shop.example.com"}]
`
	if err := l.any().Apply(l.soon(), []byte(yaml)); err != nil {
		t.Fatal(err)
	}
	n := l.nodes["two"].node
	for _, r := range []UserRequest{{"root", secretWord, config.PlatformOrg, ""}, {"vic", secretWord, "acme", state.Viewer}, {"ana", secretWord, "acme", state.Admin}} {
		if err := n.userAdd(l.soon(), r); err != nil {
			t.Fatal(err)
		}
	}
	root, vic, ana := l.signIn(n, "root", secretWord), l.signIn(n, "vic", secretWord), l.signIn(n, "ana", secretWord)
	l.eventually("everybody knows the users", func() bool { return len(l.nodes["master"].node.Users(config.PlatformOrg)) == 3 })

	form, err := n.Form("acme", "shop")
	if err != nil {
		t.Fatal(err)
	}
	form.Headers = append(form.Headers, config.Header{Name: "X-New", Value: text("not-saved-yet")})
	form.JSON = []config.Pair{{Name: "key", Value: "other"}}
	try := func(a *state.Actor, org string, f *config.CheckForm) []Answer[Trial] {
		t.Helper()
		out, err := n.Test(l.soon(), a, org, f)
		if err != nil || len(out) != 2 {
			t.Fatal(out, err)
		}
		return out
	}
	for _, a := range try(ana, "acme", form) {
		if a.Missing != "" || a.Data.Refused != "" || a.Data.Status != 200 || !strings.Contains(a.Data.Error, "[hidden]") || strings.Contains(a.Data.Error, "hidden-header-value") {
			t.Errorf("%+v", a)
		}
	}
	form.JSON[0] = config.Pair{Name: "new", Value: "other"}
	for _, a := range try(ana, "acme", form) {
		if strings.Contains(a.Data.Error, "not-saved-yet") {
			t.Errorf("%+v", a)
		}
	}
	for _, a := range try(root, "closed", &config.CheckForm{Type: "http", Target: echo.URL}) { // without a name yet
		if !strings.Contains(a.Data.Error, "127.0.0.1") || a.Data.Status != 0 || a.Data.Failure == "" {
			t.Errorf("reached an address that is not allowed: %+v", a)
		}
	}
	if _, err := n.Test(l.soon(), vic, "acme", form); err != state.ErrRole {
		t.Errorf("a viewer: %v", err)
	}
	if _, err := n.Test(l.soon(), ana, "closed", form); err != state.ErrNoOrg {
		t.Errorf("another organization: %v", err)
	}
	form.Rev = "older"
	if _, err := n.Test(l.soon(), ana, "acme", form); err == nil {
		t.Error("tested an older definition")
	}
	// Other nodes do not trust the one that asks.
	var got Trial
	for _, a := range []state.Actor{*vic, {User: ana.User, Epoch: 9}, {}} {
		if err := n.send(l.soon(), n.api, "n1", "/try", trial{Actor: a, Org: "acme"}, &got); err != nil || got.Refused == "" || !got.At.IsZero() {
			t.Errorf("%+v: %+v, %v", a, got, err)
		}
	}
	refused := 0
	for range 12 {
		for _, a := range try(root, "closed", &config.CheckForm{Type: "icmp", Target: "127.0.0.1"}) {
			if a.Data.Refused == ErrOften.Error() {
				refused++
			}
		}
	}
	if refused != 2*3 { // one was used above, and ten are allowed
		t.Errorf("%d tests were refused", refused)
	}
	if n := l.openIncidents(n); n != 0 {
		t.Errorf("%d incidents", n)
	}
}
