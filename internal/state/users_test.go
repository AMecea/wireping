package state

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"wireping/internal/config"
)

// people starts with a platform admin, and an admin and a viewer of acme. The
// last one also belongs to globex.
func people(t *testing.T) *machine {
	m := start(t)
	add := func(name string, platform bool, orgs map[string]Member) {
		m.do(Command{Op: OpUser, At: t0, User: &User{Name: name, Password: "hash of " + name, Platform: platform, Orgs: orgs}}, "")
	}
	add("root", true, nil)
	add("ana", false, map[string]Member{"acme": {Role: Admin}})
	add("vic", false, map[string]Member{"acme": {Role: Viewer}, "globex": {Role: Admin}})
	m.do(Command{Op: OpConfig, At: t0, Config: []byte("first"), Orgs: []string{"acme", "globex"}}, "")
	return m
}

func (m *machine) actor(name string) *Actor {
	u, ok := m.UserNamed(name)
	if !ok {
		m.t.Fatalf("no user %s", name)
	}
	return &Actor{u.ID, u.Epoch}
}

func (m *machine) invite(by *Actor, hash, org string, role Role, err string) {
	m.t.Helper()
	m.do(Command{Op: OpInvite, At: t0, Actor: by, Invite: &Invite{ID: hash, Hash: hash, Org: org, Role: role, Until: t0.Add(7 * 24 * time.Hour)}}, err)
}

func TestWhoMayChangeWhat(t *testing.T) {
	stale := func(m *machine) *Actor {
		a := m.actor("ana")
		m.do(Command{Op: OpPassword, At: t0, User: &User{ID: a.User, Password: "new"}}, "")
		return a
	}
	disabled := func(m *machine) *Actor {
		m.do(Command{Op: OpAccess, At: t0, Access: &Access{User: m.actor("ana").User, Org: config.PlatformOrg, Disabled: true}}, "")
		return m.actor("ana")
	}
	named := func(name string) func(*machine) *Actor { return func(m *machine) *Actor { return m.actor(name) } }
	const signIn, role, foreign = "sign in again", "only an admin", "no such organization"
	for _, tc := range []struct {
		who      string
		actor    func(*machine) *Actor
		acme     string // error for a change in this organization
		globex   string
		platform string
	}{
		{"platform admin", named("root"), "", "", ""},
		{"admin of acme", named("ana"), "", foreign, foreign},
		{"viewer of acme, admin of globex", named("vic"), role, "", foreign},
		{"somebody unknown", func(*machine) *Actor { return &Actor{"u99", 1} }, signIn, signIn, signIn},
		{"nobody", func(*machine) *Actor { return &Actor{} }, signIn, signIn, signIn},
		{"an ended session", stale, signIn, signIn, signIn},
		{"a disabled user", disabled, signIn, signIn, signIn},
	} {
		for org, want := range map[string]string{"acme": tc.acme, "globex": tc.globex, config.PlatformOrg: tc.platform} {
			t.Run(tc.who+" in "+org, func(t *testing.T) {
				m := people(t)
				m.do(Command{Op: OpInvite, At: t0, Invite: &Invite{ID: "open", Hash: "open", Org: org, Role: Admin, Until: t0.Add(time.Hour)}}, "")
				other := map[string]string{"acme": "vic", "globex": "vic", config.PlatformOrg: "vic"}[org]
				if tc.who == "viewer of acme, admin of globex" {
					other = "ana"
				}
				a := tc.actor(m)
				m.do(Command{Op: OpEdit, At: t0, Actor: a, Org: org, Base: m.ConfigIndex, Config: []byte("changed"), Orgs: []string{"acme", "globex"}}, want)
				if (string(m.Config) == "changed") != (want == "") {
					t.Errorf("the configuration is %q", m.Config)
				}
				m.invite(a, "x", org, Viewer, want)
				m.do(Command{Op: OpUninvite, At: t0, Actor: a, Invite: &Invite{ID: "open", Org: org}}, want)
				if want == "" && other == "ana" && org == "globex" {
					want = "no such user" // she is not a member there
				}
				m.do(Command{Op: OpAccess, At: t0, Actor: a, Access: &Access{User: m.actor(other).User, Org: org, Role: Admin}}, want)
			})
		}
	}
}

func TestNobodyRaisesTheirOwnRights(t *testing.T) {
	m := people(t)
	ana, vic := m.actor("ana"), m.actor("vic")
	m.do(Command{Op: OpAccess, At: t0, Actor: vic, Access: &Access{User: vic.User, Org: "acme", Role: Admin}}, "only an admin")
	m.do(Command{Op: OpAccess, At: t0, Actor: ana, Access: &Access{User: ana.User, Org: "acme", Role: Viewer}}, "your own access")
	m.do(Command{Op: OpUser, At: t0, Actor: ana, User: &User{Name: "friend", Platform: true}}, "with an invitation")
	m.do(Command{Op: OpPassword, At: t0, Actor: ana, User: &User{ID: vic.User, Password: "x"}}, "somebody else")
	// An invitation of another organization cannot be cancelled by naming the own one.
	m.invite(nil, "g", "globex", Viewer, "")
	m.do(Command{Op: OpUninvite, At: t0, Actor: ana, Invite: &Invite{ID: "g", Org: "acme"}}, "no such invitation")
	// An edit made from an older configuration does not undo a newer one.
	m.do(Command{Op: OpEdit, At: t0, Actor: ana, Org: "acme", Base: m.ConfigIndex - 1, Config: []byte("old")}, "at the same time")
	m.do(Command{Op: OpConfig, At: t0, Base: m.ConfigIndex - 1, Config: []byte("old")}, "at the same time")
}

func TestSessionsEnd(t *testing.T) {
	for what, c := range map[string]Command{
		"password": {Op: OpPassword, User: &User{Password: "new"}},
		"role":     {Op: OpAccess, Access: &Access{Org: "acme", Role: Viewer}},
		"disabled": {Op: OpAccess, Access: &Access{Org: "acme", Disabled: true}},
		"account":  {Op: OpAccess, Access: &Access{Org: config.PlatformOrg, Disabled: true}},
		"removed":  {Op: OpAccess, Access: &Access{Org: "acme", Remove: true}},
	} {
		m := people(t)
		ana, vic := m.actor("ana"), m.actor("vic")
		if c.User != nil {
			c.User.ID = ana.User
		} else {
			c.Access.User = ana.User
		}
		c.At = t0
		m.do(c, "")
		if err := m.May(ana, "acme", Viewer); err != ErrSignIn {
			t.Errorf("%s: the session goes on: %v", what, err)
		}
		if err := m.May(vic, "acme", Viewer); err != nil {
			t.Errorf("%s: somebody else has to sign in too: %v", what, err)
		}
	}
}

func TestMembership(t *testing.T) {
	m := people(t)
	set := func(name string, a Access, err string) {
		t.Helper()
		a.User = m.actor(name).User
		m.do(Command{Op: OpAccess, At: t0, Access: &a}, err)
	}
	set("vic", Access{Org: "acme", Disabled: true}, "")
	vic, _ := m.UserNamed("vic")
	if vic.Role("acme") != "" || vic.Role("globex") != Admin || vic.Orgs["acme"].Role != Viewer {
		t.Errorf("disabled in one organization: %+v", vic)
	}
	set("vic", Access{Org: "acme"}, "")
	if vic, _ = m.UserNamed("vic"); vic.Role("acme") != Viewer {
		t.Errorf("enabled again: %+v", vic)
	}
	set("vic", Access{Org: "acme", Remove: true}, "")
	set("vic", Access{Org: "globex", Remove: true}, "")
	if _, ok := m.UserNamed("vic"); ok {
		t.Error("an account without an organization stays, where no admin sees it")
	}
	set("root", Access{Org: config.PlatformOrg}, "last platform admin")
	set("root", Access{Org: config.PlatformOrg, Role: Admin, Disabled: true}, "last platform admin")
	set("root", Access{Org: config.PlatformOrg, Role: Admin, Remove: true}, "last platform admin")
	m.do(Command{Op: OpUser, At: t0, User: &User{Name: "second", Platform: true}}, "")
	set("root", Access{Org: config.PlatformOrg, Role: Admin, Disabled: true}, "")
	set("second", Access{Org: config.PlatformOrg, Role: Admin, Remove: true}, "last platform admin") // the other one is disabled
	set("root", Access{Org: config.PlatformOrg, Role: Admin}, "")
	set("second", Access{Org: config.PlatformOrg, Role: Admin, Remove: true}, "")

	ana := m.actor("ana").User
	m.do(Command{Op: OpEdit, At: t0, Base: m.ConfigIndex, Orgs: []string{"globex"}}, "") // acme is gone
	m.do(Command{Op: OpEdit, At: t0, Base: m.ConfigIndex, Orgs: []string{"acme", "globex"}}, "")
	if u := m.Users[ana]; u.Role("acme") != "" {
		t.Errorf("a new organization with the ID of an old one has its members: %+v", u)
	}
}

func TestInvitations(t *testing.T) {
	m := people(t)
	accept := func(hash, name string, at time.Time, actor *Actor, err string) {
		t.Helper()
		m.do(Command{Op: OpAccept, At: at, Token: hash, Actor: actor, User: &User{Name: name, Password: "hash", Platform: true, Orgs: map[string]Member{"globex": {Role: Admin}}}}, err)
	}
	m.invite(m.actor("ana"), "one", "acme", Viewer, "")
	accept("wrong", "new", t0, nil, "not valid")
	accept("one", "ana", t0, nil, "already taken") // which does not use it up
	accept("one", "new", t0, nil, "")
	accept("one", "newer", t0, nil, "not valid")
	u, _ := m.UserNamed("new")
	if u.Platform || len(u.Orgs) != 1 || u.Role("acme") != Viewer {
		t.Errorf("somebody invited themselves to more: %+v", u)
	}
	m.invite(nil, "late", "acme", Viewer, "")
	accept("late", "later", t0.Add(7*24*time.Hour+time.Second), nil, "expired")
	m.invite(nil, "again", "globex", Viewer, "")
	accept("again", "", t0, m.actor("vic"), "already a member")
	accept("again", "", t0, m.actor("ana"), "")
	if u, _ := m.UserNamed("ana"); u.Role("acme") != Admin || u.Role("globex") != Viewer {
		t.Errorf("in two organizations: %+v", u)
	}
	m.invite(nil, "top", config.PlatformOrg, Admin, "")
	accept("top", "", t0, m.actor("ana"), "")
	if u, _ := m.UserNamed("ana"); !u.Platform {
		t.Error("not a platform admin")
	}
	for i := range maxInvites - 1 { // "late" is still there
		m.invite(nil, fmt.Sprint("many", i), "acme", Viewer, "")
	}
	m.invite(nil, "last", "acme", Viewer, "too many")
	m.invite(nil, "elsewhere", "globex", Viewer, "")
	m.do(Command{Op: OpPrune, At: t0.Add(8 * 24 * time.Hour)}, "")
	if len(m.Invites) != 0 {
		t.Errorf("%d expired invitations are left", len(m.Invites))
	}
}

func TestAuditLog(t *testing.T) {
	m := start(t)
	entry := []Entry{{Who: "root", Org: "acme", What: "changed something"}}
	m.do(Command{Op: OpConfig, At: t0, Audit: entry}, "")
	if len(m.Audit) != 0 {
		t.Error("older members do not have this log, so the states would differ")
	}
	m = people(t)
	m.Audit = nil
	m.do(Command{Op: OpEdit, At: t0, Actor: m.actor("vic"), Org: "acme", Audit: entry}, "only an admin")
	if len(m.Audit) != 0 {
		t.Error("a refused change is in the log")
	}
	for range maxAudit + 5 {
		m.do(Command{Op: OpEdit, At: t0, Base: m.ConfigIndex, Orgs: []string{"acme"}, Audit: entry}, "")
	}
	if len(m.Audit) != maxAudit || !m.Audit[0].At.Equal(t0) {
		t.Errorf("%d entries, the first %+v", len(m.Audit), m.Audit[0])
	}
}

// What older versions wrote does not know users, and must still load.
func TestSnapshotsOfOlderVersions(t *testing.T) {
	m := start(t)
	m.do(Command{Op: OpConfig, At: t0, Config: []byte("a")}, "")
	b, _ := json.Marshal(m.State)
	var old map[string]any
	json.Unmarshal(b, &old)
	for _, field := range []string{"Format", "ConfigEdited", "Users", "NextUser", "Invites", "Audit"} {
		if _, ok := old[field]; !ok {
			t.Fatalf("no field %s", field)
		}
		delete(old, field)
	}
	b, _ = json.Marshal(old)
	s := New()
	if err := json.Unmarshal(b, s); err != nil {
		t.Fatal(err)
	}
	m = &machine{s, t, m.n}
	m.do(Command{Op: OpConfig, At: t0, Config: []byte("b")}, "") // without Base, like from an older leader
	m.do(Command{Op: OpUser, At: t0, User: &User{Name: "root", Platform: true}}, "")
	m.invite(nil, "one", config.PlatformOrg, Admin, "")
	if _, ok := m.UserNamed("root"); !ok || string(m.Config) != "b" {
		t.Errorf("state %+v", m.State)
	}
	m.do(Command{Op: OpToken, At: t0, Token: "t", Until: t0.Add(time.Hour)}, "")
	m.do(Command{Op: OpJoin, At: t0, Token: "t", Node: &Node{Name: "old", Pin: "p", Key: "k"}}, "older version")
	m.do(Command{Op: OpJoin, At: t0, Token: "t", Node: &Node{Name: "new", Pin: "p", Key: "k", Format: config.Format}}, "")
}

// Every member has to reach the same result from the same commands.
func TestAccountsAreDeterministic(t *testing.T) {
	var all []string
	for range 5 {
		m := people(t)
		m.invite(nil, "a", "acme", Viewer, "")
		m.invite(nil, "b", "globex", Viewer, "")
		m.do(Command{Op: OpAccept, At: t0, Token: "a", User: &User{Name: "x"}}, "")
		m.do(Command{Op: OpEdit, At: t0, Base: m.ConfigIndex, Orgs: []string{"globex"}}, "")
		b, _ := json.Marshal(m.State)
		all = append(all, string(b))
	}
	if slices.Sort(all); all[0] != all[len(all)-1] {
		t.Errorf("different results:\n%s", strings.Join(all, "\n"))
	}
}

// Somebody with an account gets into another organization, and out again.
func TestAccessToSeveralOrganizations(t *testing.T) {
	m := people(t)
	root, ana, vic := m.actor("root"), m.actor("ana"), m.actor("vic")
	grant := func(by *Actor, user, org string, role Role, err string) {
		t.Helper()
		m.do(Command{Op: OpAccess, At: t0, Actor: by, Access: &Access{User: user, Org: org, Role: role, Grant: true}}, err)
	}
	// Whether there is such a user must not be visible to admins of an organization.
	grant(ana, vic.User, "acme", Admin, "no such organization")
	grant(ana, "u99", "acme", Admin, "no such organization")
	grant(vic, ana.User, "globex", Viewer, "no such organization")
	grant(root, "u99", "globex", Viewer, "no such user")

	grant(root, ana.User, "globex", Viewer, "")
	if err := m.May(ana, "globex", Viewer); err != nil {
		t.Errorf("without signing in again: %v", err)
	}
	if err := m.May(ana, "globex", Admin); err != ErrRole {
		t.Errorf("more than was given: %v", err)
	}
	grant(root, ana.User, "globex", Viewer, "") // again
	if err := m.May(ana, "globex", Viewer); err != nil {
		t.Errorf("a repeated change ends the session: %v", err)
	}
	m.do(Command{Op: OpAccess, At: t0, Actor: vic, Access: &Access{User: ana.User, Org: "globex", Remove: true}}, "")
	if a, b := m.May(ana, "acme", Admin), m.May(ana, "globex", Viewer); a != nil || b != ErrNoOrg {
		t.Errorf("after losing one of two: %v, %v", a, b)
	}
	grant(nil, ana.User, "globex", Admin, "") // from the command line
	grant(nil, ana.User, "globex", Viewer, "")
	if err := m.May(ana, "globex", Viewer); err != ErrSignIn {
		t.Errorf("another role must end the session: %v", err)
	}

	// An admin of an organization cannot sign a platform admin out.
	m.do(Command{Op: OpAccess, At: t0, Access: &Access{User: root.User, Org: "acme", Role: Viewer, Grant: true}}, "")
	m.do(Command{Op: OpAccess, At: t0, Actor: m.actor("ana"), Access: &Access{User: root.User, Org: "acme", Role: Admin}}, "")
	if err := m.May(root, "acme", Admin); err != nil {
		t.Error(err)
	}
}

func TestInvitationsEndWithTheRightsOfTheirSender(t *testing.T) {
	for what, x := range map[string]Access{
		"removed":              {Org: "acme", Remove: true},
		"disabled":             {Org: "acme", Disabled: true},
		"viewer":               {Org: "acme", Role: Viewer},
		"account disabled":     {Org: config.PlatformOrg, Disabled: true},
		"account removed":      {Org: config.PlatformOrg, Remove: true},
		"changed, but may yet": {Org: "globex", Role: Viewer, Grant: true},
	} {
		m := people(t)
		ana := m.actor("ana")
		m.do(Command{Op: OpInvite, At: t0, Actor: ana, Invite: &Invite{ID: "kept", Hash: "kept", Org: "acme", Role: Admin, From: ana.User, Until: t0.Add(time.Hour)}}, "")
		x.User = ana.User
		m.do(Command{Op: OpAccess, At: t0, Access: &x}, "")
		want := "not valid"
		if x.Grant {
			want = ""
		}
		m.do(Command{Op: OpAccept, At: t0, Token: "kept", User: &User{Name: "back", Password: "hash"}}, want)
		if t.Failed() {
			t.Fatal(what)
		}
	}
	m := people(t)
	m.invite(nil, "other", "acme", Admin, "")
	m.do(Command{Op: OpAccess, At: t0, Access: &Access{User: m.actor("vic").User, Org: "acme", Disabled: true}}, "")
	m.do(Command{Op: OpAccept, At: t0, Token: "other", Actor: m.actor("vic")}, "is disabled")
}

func TestOneOrganizationCannotUseUpEverything(t *testing.T) {
	m := people(t)
	m.Audit = nil
	log := func(org string, n int) {
		for range n {
			m.do(Command{Op: OpEdit, At: t0, Base: m.ConfigIndex, Orgs: []string{"acme", "globex"}, Audit: []Entry{{Who: "x", Org: org, What: "y"}}}, "")
		}
	}
	log("globex", 50)
	log("acme", maxAudit+100)
	count := map[string]int{}
	for _, e := range m.Audit {
		count[e.Org]++
	}
	if count["globex"] != 50 || count["acme"] != maxAudit-50 {
		t.Errorf("audit log: %v", count)
	}
	for i := range maxMembers - 2 { // there are two
		m.do(Command{Op: OpUser, At: t0, User: &User{Name: fmt.Sprint("m", i), Orgs: map[string]Member{"acme": {Role: Viewer}}}}, "")
	}
	m.invite(nil, "full", "acme", Viewer, "")
	m.do(Command{Op: OpAccept, At: t0, Token: "full", User: &User{Name: "last"}}, "500 members")
	m.do(Command{Op: OpUser, At: t0, User: &User{Name: "elsewhere", Orgs: map[string]Member{"globex": {Role: Viewer}}}}, "")
}

func TestOldIncidentsAreDroppedFairly(t *testing.T) {
	for _, format := range []int{0, 2} {
		m := start(t)
		m.Format = format
		for i := range maxIncidents + 10 {
			id := fmt.Sprintf("a%05d", i)
			m.Incidents[id] = Incident{ID: id, Org: "acme", Check: "x", Opened: t0, Resolved: t0.Add(time.Duration(i) * time.Second)}
		}
		for i := range 20 {
			id := fmt.Sprintf("g%05d", i)
			m.Incidents[id] = Incident{ID: id, Org: "globex", Check: "x", Opened: t0, Resolved: t0.Add(-time.Minute)} // older than all others
		}
		m.do(Command{Op: OpPrune, At: t0.Add(24 * time.Hour)}, "")
		left := map[string]int{}
		for _, i := range m.Incidents {
			left[i.Org]++
		}
		want := map[string]int{"acme": maxIncidents - 20, "globex": 20}
		if format < 2 { // the same as older members
			want = map[string]int{"acme": maxIncidents}
		}
		_, newest := m.Incidents[fmt.Sprintf("a%05d", maxIncidents+9)]
		if fmt.Sprint(left) != fmt.Sprint(want) || !newest {
			t.Errorf("format %d: %v, want %v, newest kept: %v", format, left, want, newest)
		}
	}
}
