package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"wireping/internal/cluster"
	"wireping/internal/limit"
	"wireping/internal/password"
	"wireping/internal/state"
)

const (
	sessionLife = 12 * time.Hour
	deviceLife  = 180 * 24 * time.Hour
	maxSessions = 2000
	maxPerUser  = 20
)

type session struct {
	actor state.Actor
	until time.Time
}

// sessions are in the memory of one node only. Each of them ends as soon as this
// node learns that the person's password or rights changed.
type sessions struct {
	node *cluster.Node
	name string // of the cookie: a browser sends it to all ports of a machine
	key  []byte
	now  func() time.Time

	mu  sync.Mutex
	all map[[32]byte]session // by hash of the token

	address    *limit.Limiter // failed attempts from one place
	account    *limit.Limiter // failed attempts for one name from one place
	everywhere *limit.Limiter // failed attempts for one name from everywhere
	device     *limit.Limiter // failed attempts from a browser that signed in before
	invites    *limit.Limiter // failed attempts to guess an invitation, or a free name with one
	hashing    *crowd         // so that nobody keeps the few places for hashes busy
}

func newSessions(n *cluster.Node) *sessions {
	return &sessions{node: n, key: n.Derive("devices"), now: time.Now, all: map[[32]byte]session{},
		name:    "wireping-" + hex.EncodeToString(n.Derive("cookie " + n.ID()))[:8],
		address: limit.New(30, 10*time.Second), account: limit.New(10, 30*time.Second), everywhere: limit.New(50, 20*time.Second),
		device: limit.New(10, 30*time.Second), invites: limit.New(20, 10*time.Second), hashing: newCrowd(100, 2)}
}

// open starts a session and returns its token.
func (s *sessions) open(a state.Actor) string {
	token := rand.Text() + rand.Text()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var oldest, own [32]byte
	mine := 0
	for k, e := range s.all {
		if !now.Before(e.until) {
			delete(s.all, k)
			continue
		}
		if old, ok := s.all[oldest]; !ok || e.until.Before(old.until) {
			oldest = k
		}
		if e.actor.User == a.User {
			if old, ok := s.all[own]; !ok || e.until.Before(old.until) {
				own = k
			}
			mine++
		}
	}
	if mine >= maxPerUser {
		delete(s.all, own)
	} else if len(s.all) >= maxSessions {
		delete(s.all, oldest)
	}
	s.all[sha256.Sum256([]byte(token))] = session{a, now.Add(sessionLife)}
	return token
}

func (s *sessions) close(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.all, sha256.Sum256([]byte(token)))
}

// find returns who a token belongs to.
func (s *sessions) find(token string) (*state.Actor, state.User, error) {
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	e, ok := s.all[key]
	if ok && !s.now().Before(e.until) {
		delete(s.all, key)
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return nil, state.User{}, state.ErrSignIn
	}
	u, err := s.node.Who(&e.actor)
	if err != nil {
		s.close(token)
		return nil, state.User{}, err
	}
	return &e.actor, u, nil
}

func (s *server) cookie(r *http.Request, name string) string {
	if s.isExternal(r) {
		return "__Host-" + name // browsers accept it only over HTTPS and from this host
	}
	return name
}

func (s *server) setCookie(w http.ResponseWriter, r *http.Request, name, value string, life time.Duration) {
	c := &http.Cookie{Name: s.cookie(r, name), Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.isExternal(r)}
	if value == "" {
		c.MaxAge = -1
	} else if life > 0 {
		c.MaxAge = int(life.Seconds())
	}
	http.SetCookie(w, c)
}

func (s *server) token(r *http.Request) string {
	if c, err := r.Cookie(s.cookie(r, s.sessions.name)); err == nil {
		return c.Value
	}
	return ""
}

// proof shows that somebody signed in with a name from this browser.
// It allows nothing, but such a browser has its own limit: somebody who keeps
// guessing a password does not lock the owner out.
func (s *sessions) proof(name, nonce string) string {
	h := hmac.New(sha256.New, s.key)
	fmt.Fprintf(h, "%s\n%s", name, nonce)
	return nonce + "." + hex.EncodeToString(h.Sum(nil))
}

func (s *server) knownDevice(r *http.Request, name string) (nonce string, ok bool) {
	c, err := r.Cookie(s.cookie(r, s.sessions.name+"-device"))
	if err != nil {
		return "", false
	}
	nonce, _, _ = strings.Cut(c.Value, ".")
	return nonce, hmac.Equal([]byte(c.Value), []byte(s.sessions.proof(name, nonce)))
}

// tooMany tells how long to wait.
type tooMany struct {
	wait time.Duration
	of   string
}

func (t tooMany) Error() string {
	return fmt.Sprintf("too many %s, try again in %d seconds", t.of, max(int(t.wait.Round(time.Second).Seconds()), 1))
}

// take uses a try of each limiter up, or none of them. The result gives them back.
func take(keys map[*limit.Limiter]string) (give func(), err error) {
	var taken []*limit.Limiter
	give = func() {
		for _, l := range taken {
			l.Give(keys[l])
		}
	}
	for l, key := range keys {
		if wait := l.Take(key); wait > 0 {
			give()
			return nil, tooMany{wait, "failed attempts"}
		}
		taken = append(taken, l)
	}
	return give, nil
}

func (s *server) signIn(c *call) (any, error) {
	var in struct{ Name, Password string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	if len(in.Name) > 100 {
		in.Name = ""
	}
	name, from := strings.ToLower(strings.TrimSpace(in.Name)), s.client(c.r)
	keys := map[*limit.Limiter]string{s.sessions.address: from, s.sessions.account: from + " " + name, s.sessions.everywhere: name}
	one := from + " " + name
	if nonce, ok := s.knownDevice(c.r, name); ok {
		keys, one = map[*limit.Limiter]string{s.sessions.device: nonce}, nonce
	}
	done, ok := s.sessions.hashing.enter(one)
	if !ok {
		return nil, password.ErrBusy
	}
	defer done()
	// A try is used up before the password is checked, so that many at the same
	// time do not get around the limit.
	give, err := take(keys)
	if err != nil {
		return nil, err
	}
	actor, err := s.node.SignIn(c.r.Context(), name, in.Password)
	if err != nil {
		if errors.Is(err, password.ErrBusy) {
			give()
		}
		return nil, err
	}
	give()
	s.setCookie(c.w, c.r, s.sessions.name+"-device", s.sessions.proof(name, rand.Text()), deviceLife)
	return s.welcome(c, actor)
}

// welcome opens a session in place of the one that the browser had.
func (s *server) welcome(c *call, a *state.Actor) (any, error) {
	s.sessions.close(s.token(c.r))
	u, err := s.node.Who(a)
	if err != nil {
		return nil, err
	}
	s.setCookie(c.w, c.r, s.sessions.name, s.sessions.open(*a), 0)
	return s.about(u), nil
}

func (s *server) signOut(c *call) (any, error) {
	s.sessions.close(s.token(c.r))
	s.setCookie(c.w, c.r, s.sessions.name, "", 0)
	return nil, nil
}

func (s *server) changePassword(c *call) (any, error) {
	var in struct{ Current, New string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	done, ok := s.sessions.hashing.enter(c.actor.User)
	if !ok {
		return nil, password.ErrBusy
	}
	defer done()
	give, err := take(map[*limit.Limiter]string{s.sessions.account: "change " + c.actor.User})
	if err != nil {
		return nil, err
	}
	a, err := s.node.ChangePassword(c.r.Context(), c.actor, in.Current, in.New)
	if err != nil {
		if !errors.Is(err, cluster.ErrCurrent) {
			give()
		}
		return nil, err
	}
	give()
	return s.welcome(c, a)
}

// invitation shows what a link is for, before somebody uses it.
func (s *server) invitation(c *call) (any, error) {
	var in struct{ Token string }
	if err := c.read(&in); err != nil {
		return nil, err
	}
	give, err := take(map[*limit.Limiter]string{s.sessions.invites: s.client(c.r)})
	if err != nil {
		return nil, err
	}
	i, err := s.node.Invited(in.Token)
	if err != nil {
		return nil, err
	}
	give()
	return map[string]any{"organization": s.orgName(i.Org), "role": i.Role, "until": i.Until.UnixMilli()}, nil
}

func (s *server) accept(c *call) (any, error) {
	var in struct {
		Token, Name, Password string
		SignedIn              bool // add it to the account of the person who is signed in
	}
	if err := c.read(&in); err != nil {
		return nil, err
	}
	give, err := take(map[*limit.Limiter]string{s.sessions.invites: s.client(c.r)})
	if err != nil {
		return nil, err
	}
	if _, err := s.node.Invited(in.Token); err != nil {
		return nil, err
	}
	done, ok := s.sessions.hashing.enter(in.Token)
	if !ok {
		return nil, password.ErrBusy
	}
	defer done()
	if in.SignedIn {
		if c.actor == nil {
			return nil, state.ErrSignIn
		}
		if err := s.node.Accept(c.r.Context(), c.actor, in.Token, "", ""); err != nil {
			return nil, err
		}
		give()
		u, err := s.node.Who(c.actor)
		return s.about(u), err
	}
	if err := s.node.Accept(c.r.Context(), nil, in.Token, in.Name, in.Password); err != nil {
		return nil, err // counts as failed: trying names tells which ones exist
	}
	give()
	a, err := s.node.SignIn(c.r.Context(), in.Name, in.Password)
	if err != nil {
		return nil, err
	}
	return s.welcome(c, a)
}
