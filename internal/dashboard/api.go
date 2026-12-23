package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"wireping/internal/cluster"
	"wireping/internal/config"
	"wireping/internal/limit"
	"wireping/internal/password"
	"wireping/internal/state"
)

// call is a request to the API.
type call struct {
	w     http.ResponseWriter
	r     *http.Request
	actor *state.Actor // nil if nobody is signed in
	user  state.User
	org   string      // the organization that the request is about
	cfg   *config.Org // nil for the platform's own
}

func (c *call) read(into any) error {
	d := json.NewDecoder(c.r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return badRequest("the request cannot be read")
	}
	return nil
}

type badRequest string

func (b badRequest) Error() string { return string(b) }

var errNotFound = errors.New("not found")

// access is who may use a route.
type access int

const (
	anybody access = iota
	person         // signed in
	viewer         // of the organization in the path
	admin
)

// route is one entry of the API. All of them are in one list, so that no
// permission is forgotten: the tests try each one as everybody.
type route struct {
	pattern  string
	need     access
	platform bool // also works for the platform's own organization
	local    bool // also for accounts that the command line acts as
	do       func(*call) (any, error)
}

const inOrg = "/api/organizations/{org}/"

func (s *server) list() []route {
	return []route{
		{"GET /api/me", anybody, false, true, s.me},
		{"POST /api/sign-in", anybody, false, false, s.signIn},
		{"POST /api/sign-out", anybody, false, false, s.signOut},
		{"POST /api/invitation", anybody, false, false, s.invitation},
		{"POST /api/invitation/accept", anybody, false, false, s.accept},
		{"POST /api/password", person, false, false, s.changePassword},

		{"GET " + inOrg + "overview", viewer, false, true, s.overview},
		{"GET " + inOrg + "checks/{check}", viewer, false, true, s.check},
		{"GET " + inOrg + "incidents", viewer, true, true, s.incidents},
		{"GET " + inOrg + "nodes", viewer, true, true, s.nodes},
		{"GET " + inOrg + "events", viewer, true, false, s.events},

		{"GET " + inOrg + "checks/{check}/form", admin, false, true, s.form},
		{"POST " + inOrg + "edit", admin, true, true, s.edit},
		{"POST " + inOrg + "test", admin, false, true, s.test},
		{"GET " + inOrg + "settings", admin, true, false, s.settings},
		{"GET " + inOrg + "audit", admin, true, false, s.audit},
		{"GET " + inOrg + "members", admin, true, false, s.members},
		{"PUT " + inOrg + "members/{user}", admin, true, false, s.setMember},
		{"DELETE " + inOrg + "members/{user}", admin, true, false, s.removeMember},
		{"POST " + inOrg + "invitations", admin, true, false, s.invite},
		{"DELETE " + inOrg + "invitations/{invitation}", admin, true, false, s.uninvite},
	}
}

func (s *server) api() *http.ServeMux {
	mux := http.NewServeMux()
	for _, rt := range s.list() {
		s.add(mux, rt, func(c *call) error {
			if token := s.token(c.r); token != "" {
				c.actor, c.user, _ = s.sessions.find(token)
			}
			return nil
		})
	}
	mux.HandleFunc("/api/", notFound)
	return mux
}

func notFound(w http.ResponseWriter, _ *http.Request) {
	fail(w, http.StatusNotFound, errNotFound.Error())
}

// ActAs is the header with the account that a request to Local is for.
const ActAs = "Wireping-User"

// Local serves the command line of this machine, which may act as any account.
// What that account may do is decided as for a browser. Sessions, passwords and
// members are not part of it.
func Local(n *cluster.Node, version string) http.Handler {
	s := &server{node: n, opt: Options{Version: version}, cache: newCache(), changes: limit.New(60, 2*time.Second)}
	mux := http.NewServeMux()
	for _, rt := range s.list() {
		if rt.local {
			s.add(mux, rt, func(c *call) (err error) {
				if c.actor, err = n.Acting(c.r.Header.Get(ActAs)); err == nil {
					c.user, err = n.Who(c.actor)
				}
				return err
			})
		}
	}
	mux.HandleFunc("/api/", notFound)
	return mux
}

// add serves a route. The function who finds out who asks.
func (s *server) add(mux *http.ServeMux, rt route, who func(*call) error) {
	mux.HandleFunc(rt.pattern, func(w http.ResponseWriter, r *http.Request) {
		c := &call{w: w, r: r, org: r.PathValue("org")}
		err := who(c)
		if err == nil {
			err = s.admit(c, rt)
		}
		if err != nil {
			s.refuse(c, err)
			return
		}
		out, err := rt.do(c)
		if err != nil {
			s.refuse(c, err)
		} else if out != streamed {
			reply(w, r, out)
		}
	})
}

// admit decides whether a request may go on.
func (s *server) admit(c *call, rt route) error {
	if rt.need == anybody {
		return nil
	}
	if c.actor == nil {
		return state.ErrSignIn
	}
	if rt.need == person {
		return nil
	}
	role := state.Viewer
	if rt.need == admin {
		role = state.Admin
	}
	if err := s.node.May(c.actor, c.org, role); err != nil {
		return err
	}
	if c.r.Method != http.MethodGet {
		if wait := s.changes.Take(c.user.ID); wait > 0 {
			return tooMany{wait, "changes"}
		}
	}
	if c.org == config.PlatformOrg && rt.platform {
		return nil
	}
	if cfg := s.node.Config(); cfg != nil {
		c.cfg = cfg.Org(c.org)
	}
	if c.cfg == nil || c.org == config.PlatformOrg {
		return state.ErrNoOrg
	}
	return nil
}

func fail(w http.ResponseWriter, status int, message string) {
	b, _ := json.Marshal(map[string]string{"error": message})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

func (s *server) refuse(c *call, err error) {
	status := http.StatusUnprocessableEntity // a mistake that the person can correct
	var bad badRequest
	var wait tooMany
	switch {
	case errors.Is(err, state.ErrSignIn):
		status = http.StatusUnauthorized
	case errors.Is(err, state.ErrRole):
		status = http.StatusForbidden
	case errors.Is(err, state.ErrNoOrg), errors.Is(err, errNotFound):
		status = http.StatusNotFound
	case errors.Is(err, errFull), errors.Is(err, password.ErrBusy), errors.Is(err, cluster.ErrStarting):
		status = http.StatusServiceUnavailable
	case errors.As(err, &bad):
		status = http.StatusBadRequest
	case errors.As(err, &wait):
		status = http.StatusTooManyRequests
		c.w.Header().Set("Retry-After", fmt.Sprint(int(wait.wait.Seconds())+1))
	}
	message := err.Error()
	if c.cfg != nil {
		message = strings.Join(cleanAll(c.cfg.Hides(), strings.Split(message, "\n")), "\n")
	}
	fail(c.w, status, message)
}

func cleanAll(hide config.Hider, list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = hide.Clean(s)
	}
	return out
}

func reply(w http.ResponseWriter, r *http.Request, v any) {
	if v == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		fail(w, http.StatusInternalServerError, "the answer cannot be sent")
		return
	}
	var zipped []byte
	if len(b) > 2000 {
		zipped = compress(b)
	}
	send(w, r, "application/json", b, zipped)
}

type orgInfo struct {
	ID   string     `json:"id"`
	Name string     `json:"name"`
	Role state.Role `json:"role"`
}

func (s *server) orgName(id string) string {
	if id == config.PlatformOrg {
		return "Platform"
	}
	if cfg := s.node.Config(); cfg != nil {
		if o := cfg.Org(id); o != nil && o.Name != "" {
			return o.Name
		}
	}
	return id
}

// about tells a browser who is signed in, and what to show them.
func (s *server) about(u state.User) any {
	orgs := []orgInfo{}
	if cfg := s.node.Config(); cfg != nil {
		for _, o := range cfg.Organizations {
			if role := u.Role(o.ID); role != "" {
				orgs = append(orgs, orgInfo{o.ID, s.orgName(o.ID), role})
			}
		}
	}
	return map[string]any{"name": u.Name, "platform": u.Platform, "organizations": orgs, "version": s.opt.Version, "node": s.node.Name()}
}

func (s *server) me(c *call) (any, error) {
	if c.actor == nil {
		return map[string]any{"signIn": true, "starting": !s.node.Ready(), "users": s.node.HasUsers(), "node": s.node.Name(), "least": password.Least}, nil
	}
	return s.about(c.user), nil
}

func (s *server) form(c *call) (any, error) {
	f, err := s.node.Form(c.org, c.r.PathValue("check"))
	if err != nil {
		return nil, errNotFound
	}
	return f, nil
}

func (s *server) edit(c *call) (any, error) {
	var e config.Edit
	if err := c.read(&e); err != nil {
		return nil, err
	}
	if c.org != config.PlatformOrg {
		e.Org = c.org
	} else if e.Create == nil {
		return nil, badRequest("only a new organization can be added here")
	}
	return nil, s.node.Edit(c.r.Context(), c.actor, &e)
}

type trial struct {
	Node    string   `json:"node"`
	Missing string   `json:"missing,omitempty"`
	Refused string   `json:"refused,omitempty"`
	Run     *run     `json:"run,omitempty"`
	Slow    bool     `json:"slow,omitempty"`
	Cert    *certRun `json:"certificate,omitempty"`
}

type certRun struct {
	Issuer  string `json:"issuer"`
	Expires int64  `json:"expires"`
}

func (s *server) test(c *call) (any, error) {
	var f config.CheckForm
	if err := c.read(&f); err != nil {
		return nil, err
	}
	answers, err := s.node.Test(c.r.Context(), c.actor, c.org, &f)
	if err != nil {
		return nil, err
	}
	hide := c.cfg.Hides()
	out := []trial{}
	for _, a := range answers {
		t := trial{Node: a.Node, Missing: a.Missing, Refused: hide.Clean(a.Data.Refused), Slow: a.Data.Slow}
		if r := a.Data; a.Missing == "" && r.Refused == "" {
			t.Run = &run{At: r.At.UnixMilli(), Failure: string(r.Failure), Error: hide.Clean(r.Error), Status: r.Status, Timing: splitOf(r.Timing)}
			if r.Cert != nil {
				t.Cert = &certRun{hide.Clean(r.Cert.Issuer), r.Cert.NotAfter.UnixMilli()}
			}
		}
		out = append(out, t)
	}
	return map[string]any{"results": out}, nil
}

type destination struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Region string `json:"region,omitempty"`
	Chat   string `json:"chat,omitempty"`
}

type tagSetting struct {
	Tag    string   `json:"tag"`
	Paused bool     `json:"paused"`
	Alerts []string `json:"alerts"`
	Checks int      `json:"checks"`
}

// settings lists what an admin can change. Secrets have only their names.
func (s *server) settings(c *call) (any, error) {
	if c.cfg == nil {
		return map[string]any{"name": s.orgName(c.org)}, nil
	}
	o := c.cfg
	secrets := []string{}
	for name := range o.Secrets {
		secrets = append(secrets, name)
	}
	sortStrings(secrets)
	destinations := []destination{}
	for _, d := range o.Destinations {
		destinations = append(destinations, destination{d.Name, d.Type, d.Region, d.ChatID})
	}
	tags := []tagSetting{}
	for _, t := range tagsOf(o) {
		tags = append(tags, tagSetting{t.Name, t.Paused, list(o.TagAlerts[t.Name]), t.Checks})
	}
	private := []string{}
	for _, p := range o.AllowPrivate {
		private = append(private, p.String())
	}
	return map[string]any{"name": o.Name, "secrets": secrets, "destinations": destinations, "alerts": list(o.Alerts), "tags": tags, "count": len(o.Checks),
		"limits": map[string]any{"checks": o.Limits.Checks, "minInterval": config.Short(o.Limits.MinInterval), "allowPrivate": private}}, nil
}

type auditEntry struct {
	At   int64  `json:"at"`
	Who  string `json:"who"`
	Org  string `json:"organization"`
	What string `json:"what"`
}

func (s *server) audit(c *call) (any, error) {
	entries := s.node.Audit(c.org)
	n := limitOf(c.r.URL.Query(), len(entries))
	out := []auditEntry{}
	for _, e := range entries[:n] {
		out = append(out, auditEntry{e.At.UnixMilli(), e.Who, e.Org, e.What})
	}
	return map[string]any{"entries": out, "more": n < len(entries)}, nil
}

// limitOf reads how many entries of a list somebody wants.
func limitOf(q url.Values, all int) int {
	n := 50
	fmt.Sscan(q.Get("limit"), &n)
	return min(max(n, 1), 2000, all)
}

type member struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Role     state.Role `json:"role"` // empty for people without rights on the platform
	Disabled bool       `json:"disabled"`
	You      bool       `json:"you"`
	Orgs     []orgInfo  `json:"organizations,omitempty"` // for the platform
}

type invitation struct {
	ID    string     `json:"id"`
	Note  string     `json:"note"`
	Role  state.Role `json:"role"`
	By    string     `json:"by"`
	Until int64      `json:"until"`
}

func (s *server) members(c *call) (any, error) {
	people, open := []member{}, []invitation{}
	for _, u := range s.node.Users(c.org) {
		m := member{ID: u.ID, Name: u.Name, You: u.ID == c.user.ID}
		if c.cfg != nil {
			m.Role, m.Disabled = u.Orgs[c.org].Role, u.Orgs[c.org].Disabled
		} else {
			m.Disabled = u.Disabled
			if u.Platform {
				m.Role = state.Admin
			}
			for id, o := range u.Orgs {
				m.Orgs = append(m.Orgs, orgInfo{id, s.orgName(id), o.Role})
			}
			sortOrgs(m.Orgs)
		}
		people = append(people, m)
	}
	for _, i := range s.node.Invites(c.org) {
		open = append(open, invitation{i.ID, i.Note, i.Role, i.By, i.Until.UnixMilli()})
	}
	return map[string]any{"members": people, "invitations": open}, nil
}

func (s *server) setMember(c *call) (any, error) {
	var in struct {
		Role     state.Role
		Disabled bool
		Grant    bool // to somebody who is not a member yet
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if in.Grant && !c.user.Platform {
		return nil, state.ErrRole // no matter whether there is such a user
	}
	return nil, s.node.SetAccess(c.r.Context(), c.actor, state.Access{User: c.r.PathValue("user"), Org: c.org, Role: in.Role, Disabled: in.Disabled, Grant: in.Grant})
}

func (s *server) removeMember(c *call) (any, error) {
	return nil, s.node.SetAccess(c.r.Context(), c.actor, state.Access{User: c.r.PathValue("user"), Org: c.org, Remove: true})
}

// invite returns the secret of the link. Nobody can see it a second time.
func (s *server) invite(c *call) (any, error) {
	var in struct {
		Role state.Role
		Note string
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	secret, err := s.node.Invite(c.r.Context(), c.actor, c.org, in.Role, in.Note)
	if err != nil {
		return nil, err
	}
	return map[string]string{"token": secret}, nil
}

func (s *server) uninvite(c *call) (any, error) {
	return nil, s.node.Uninvite(c.r.Context(), c.actor, c.org, c.r.PathValue("invitation"))
}
