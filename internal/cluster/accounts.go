package cluster

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"wireping/internal/config"
	"wireping/internal/password"
	"wireping/internal/state"
)

const (
	inviteLife = 7 * 24 * time.Hour
	maxLog     = 50 // audit log entries for one change
)

var userPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{1,62}$`)

func checkUserName(name string) error {
	if !userPattern.MatchString(name) {
		return errors.New("a user name needs 2 to 63 lowercase letters, digits or . _ @ + -")
	}
	return nil
}

// userName accepts what a phone makes of a name while typing.
func userName(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }

func hashOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ErrPassword is the same for unknown users, disabled ones and wrong passwords.
var ErrPassword = errors.New("the user name or the password is wrong")

// SignIn checks a password. It only needs this node, so people can look at the
// dashboard even when the cluster has no majority.
func (n *Node) SignIn(ctx context.Context, name, pass string) (*state.Actor, error) {
	if !n.Ready() {
		return nil, ErrStarting
	}
	var u state.User
	n.fsm.view(func(s *state.State) { u, _ = s.UserNamed(userName(name)) })
	ok, err := password.Matches(ctx, u.Password, pass)
	if err != nil {
		return nil, err
	}
	if !ok || u.Disabled {
		return nil, ErrPassword
	}
	return &state.Actor{User: u.ID, Epoch: u.Epoch}, nil
}

// Acting returns a person that the command line of this machine acts as. It needs
// no password, because whoever can use the command line could set a new one.
func (n *Node) Acting(name string) (*state.Actor, error) {
	if !n.Ready() {
		return nil, ErrStarting
	}
	u, err := n.userNamed(name)
	if err != nil {
		return nil, err
	} else if u.Disabled {
		return nil, fmt.Errorf("the account %s is disabled", name)
	}
	return &state.Actor{User: u.ID, Epoch: u.Epoch}, nil
}

// Who returns the person behind a request, unless their access has ended.
func (n *Node) Who(a *state.Actor) (u state.User, err error) {
	n.fsm.view(func(s *state.State) { u, err = s.Who(a) })
	return u, err
}

// May tells whether a person has a role in an organization.
func (n *Node) May(a *state.Actor, org string, need state.Role) (err error) {
	n.fsm.view(func(s *state.State) { err = s.May(a, org, need) })
	return err
}

// HasUsers tells whether anybody can sign in yet.
func (n *Node) HasUsers() (has bool) {
	n.fsm.view(func(s *state.State) { has = len(s.Users) > 0 })
	return has
}

// Users lists the members of an organization, or everybody for the platform.
func (n *Node) Users(org string) (out []state.User) {
	n.fsm.view(func(s *state.State) {
		for _, u := range s.Users {
			if _, member := u.Orgs[org]; member || org == config.PlatformOrg {
				out = append(out, u)
			}
		}
	})
	slices.SortFunc(out, func(a, b state.User) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Invites lists the open invitations of an organization.
func (n *Node) Invites(org string) (out []state.Invite) {
	now := time.Now()
	n.fsm.view(func(s *state.State) {
		for _, i := range s.Invites {
			if i.Org == org && now.Before(i.Until) {
				out = append(out, i)
			}
		}
	})
	slices.SortFunc(out, func(a, b state.Invite) int { return a.Until.Compare(b.Until) })
	return out
}

// Audit returns what was changed in an organization, or in all of them for the
// platform, latest first.
func (n *Node) Audit(org string) (out []state.Entry) {
	n.fsm.view(func(s *state.State) {
		for _, e := range slices.Backward(s.Audit) {
			if e.Org == org || org == config.PlatformOrg {
				out = append(out, e)
			}
		}
	})
	return out
}

// as saves a change that a person asked for, and waits until this node knows
// it too. Whether they may do it is decided when it is saved.
func (n *Node) as(ctx context.Context, a *state.Actor, c *state.Command) error {
	if a == nil {
		return state.ErrSignIn
	}
	c.Actor = a
	return n.change(ctx, c)
}

func (n *Node) change(ctx context.Context, c *state.Command) error {
	ctx, cancel := context.WithTimeout(ctx, changeTimeout)
	defer cancel()
	res, err := n.Do(ctx, c)
	if err != nil {
		for _, known := range []error{state.ErrSignIn, state.ErrRole, state.ErrNoOrg} {
			if err.Error() == known.Error() { // it may come from another node
				return known
			}
		}
		if err.Error() == errNotAllowed.Error() {
			return errors.New("the leader runs an older version: update all nodes first")
		}
		return err
	}
	for {
		var index uint64
		n.fsm.view(func(s *state.State) { index = s.Index })
		if index >= res.Index {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil // it is saved, only not visible here yet
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Edit changes the configuration for a person.
func (n *Node) Edit(ctx context.Context, a *state.Actor, e *config.Edit) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return n.as(ctx, a, &state.Command{Op: state.OpEdit, Edit: b})
}

// Form returns the settings of a check without secrets.
func (n *Node) Form(org, check string) (*config.CheckForm, error) {
	var yaml []byte
	n.fsm.view(func(s *state.State) { yaml = s.Config })
	return config.Form(yaml, org, check)
}

// SetAccess changes what somebody may do.
func (n *Node) SetAccess(ctx context.Context, a *state.Actor, x state.Access) error {
	return n.as(ctx, a, &state.Command{Op: state.OpAccess, Access: &x})
}

// ErrCurrent means that a person does not know the password they want to change.
var ErrCurrent = errors.New("the current password is wrong")

// ChangePassword needs the current password too, so that an open browser is not
// enough to take over an account. All sessions end, and the result is for a new one.
func (n *Node) ChangePassword(ctx context.Context, a *state.Actor, current, next string) (*state.Actor, error) {
	u, err := n.Who(a)
	if err != nil {
		return nil, err
	}
	if ok, err := password.Matches(ctx, u.Password, current); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrCurrent
	}
	hash, err := password.Hash(ctx, next)
	if err != nil {
		return nil, err
	}
	err = n.as(ctx, a, &state.Command{Op: state.OpPassword, User: &state.User{ID: u.ID, Password: hash}})
	return &state.Actor{User: a.User, Epoch: a.Epoch + 1}, err // only one change can start from the old one
}

// Invite returns the secret of a new invitation. Only its hash is kept.
func (n *Node) Invite(ctx context.Context, a *state.Actor, org string, role state.Role, note string) (string, error) {
	secret := strings.ToLower(rand.Text() + rand.Text())
	return secret, n.as(ctx, a, &state.Command{Op: state.OpInvite, Invite: &state.Invite{ID: strings.ToLower(rand.Text()[:12]), Hash: hashOf(secret),
		Org: org, Role: role, Note: strings.TrimSpace(note), Until: time.Now().Add(inviteLife).UTC()}})
}

// Uninvite cancels an invitation.
func (n *Node) Uninvite(ctx context.Context, a *state.Actor, org, id string) error {
	return n.as(ctx, a, &state.Command{Op: state.OpUninvite, Invite: &state.Invite{ID: id, Org: org}})
}

// Invited returns what an invitation is for.
func (n *Node) Invited(secret string) (i state.Invite, err error) {
	if !n.Ready() {
		return i, ErrStarting
	}
	n.fsm.view(func(s *state.State) { i, err = s.Invited(hashOf(secret), time.Now()) })
	return i, err
}

// Accept uses an invitation up, for the person who is signed in or for a new
// account with the given name and password.
func (n *Node) Accept(ctx context.Context, a *state.Actor, secret, name, pass string) error {
	if _, err := n.Invited(secret); err != nil { // before any work for strangers
		return err
	}
	c := &state.Command{Op: state.OpAccept, Token: hashOf(secret)}
	if a != nil {
		return n.as(ctx, a, c)
	}
	name = userName(name)
	if err := checkUserName(name); err != nil {
		return err
	}
	if _, err := n.userNamed(name); err == nil {
		return state.Taken(name)
	}
	hash, err := password.Hash(ctx, pass)
	if err != nil {
		return err
	}
	c.User = &state.User{Name: name, Password: hash}
	return n.change(ctx, c)
}

// everyoneKnows protects members of an older version from an operation that
// they would skip. Unlike with a configuration, that could never be repaired, so
// nodes that are offline count too. It matters only once: afterwards the state
// says that all members know it, and older versions cannot join.
func (n *Node) everyoneKnows(format int) error {
	known := 0
	n.fsm.view(func(s *state.State) { known = s.Format })
	if format <= known {
		return nil
	}
	live, ready := n.live(time.Now())
	if !ready {
		return retryable{errNewLeader}
	}
	for _, m := range state.SortNodes(n.members()) {
		if r, ok := live[m.ID]; !ok {
			return fmt.Errorf("accounts need the same version on every node, and node %s is offline: start it, or remove it first", m.Name)
		} else if r.Format < format {
			return fmt.Errorf("node %s runs version %s, which does not know accounts yet: update it first", m.Name, r.Version)
		}
	}
	return nil
}

// asker names who is behind a command, for the audit log.
func (n *Node) asker(ctx context.Context, c *state.Command, s *state.State) string {
	if c.Actor != nil {
		return s.Users[c.Actor.User].Name
	}
	id := n.id.ID
	if p, ok := ctx.Value(peerKey{}).(*peerConn); ok {
		id = p.peer
	}
	return "command line on " + s.Nodes[id].Name
}

// prepareAccounts checks a change of people or by people before the leader saves
// it, and writes the audit log entry. The permission is checked again when the
// change is applied: until then it could have ended.
func (n *Node) prepareAccounts(ctx context.Context, c *state.Command) (err error) {
	if err := n.everyoneKnows(c.Op.Needs()); err != nil {
		return err
	}
	if c.Op == state.OpEdit {
		return n.prepareEdit(ctx, c)
	}
	orgs := []string{config.PlatformOrg}
	if cfg := n.config(); cfg != nil {
		for _, o := range cfg.Organizations {
			orgs = append(orgs, o.ID)
		}
	}
	validRole := func(org string, r state.Role) error {
		if !slices.Contains(orgs, org) {
			return state.ErrNoOrg
		}
		if r != state.Admin && (r != state.Viewer || org == config.PlatformOrg) {
			return errors.New("the role must be viewer or admin, and admin for the platform")
		}
		return nil
	}
	validUser := func() error {
		if c.User == nil || !password.IsHash(c.User.Password) {
			return errors.New("invalid request")
		}
		return checkUserName(c.User.Name)
	}
	n.fsm.view(func(s *state.State) {
		who := n.asker(ctx, c, s)
		log := func(org, format string, args ...any) {
			c.Audit = []state.Entry{{Who: who, Org: org, What: fmt.Sprintf(format, args...)}}
		}
		switch c.Op {
		case state.OpUser:
			if err = validUser(); err != nil {
				return
			}
			log(config.PlatformOrg, "added user %s", c.User.Name)
			if c.User.Platform {
				log(config.PlatformOrg, "added user %s as platform admin", c.User.Name)
			}
			for org, m := range c.User.Orgs {
				if err = validRole(org, m.Role); err != nil {
					return
				}
				log(org, "added user %s as %s", c.User.Name, m.Role)
			}
		case state.OpPassword:
			if c.User == nil || !password.IsHash(c.User.Password) {
				err = errors.New("invalid request")
			} else if c.Actor != nil {
				log(config.PlatformOrg, "changed the own password")
			} else {
				log(config.PlatformOrg, "set a new password for %s", s.Users[c.User.ID].Name)
			}
		case state.OpAccess:
			x := c.Access
			if x == nil {
				err = errors.New("invalid request")
				return
			}
			if x.Grant && x.Org == config.PlatformOrg {
				err = errors.New("invalid request")
				return
			}
			if x.Role != "" || x.Grant {
				if err = validRole(x.Org, x.Role); err != nil {
					return
				}
			}
			log(x.Org, "%s", accessChange(s.Users[x.User], *x))
		case state.OpInvite:
			i := c.Invite
			if i == nil || len(i.Hash) != 64 || i.ID == "" || time.Until(i.Until) > inviteLife+time.Hour {
				err = errors.New("invalid request")
				return
			}
			if err = validRole(i.Org, i.Role); err != nil {
				return
			}
			if i.Note == "" || len(i.Note) > 100 || strings.ContainsFunc(i.Note, func(r rune) bool { return !unicode.IsPrint(r) }) {
				err = errors.New("say who the invitation is for, in at most 100 characters")
				return
			}
			i.By, i.From = who, ""
			if c.Actor != nil {
				i.From = c.Actor.User
			}
			log(i.Org, "invited %s as %s", i.Note, i.Role)
		case state.OpUninvite:
			if c.Invite == nil {
				err = errors.New("invalid request")
				return
			}
			for _, i := range s.Invites {
				if i.ID == c.Invite.ID {
					log(c.Invite.Org, "cancelled the invitation for %s", i.Note)
				}
			}
		case state.OpAccept:
			if c.Actor == nil {
				if err = validUser(); err != nil {
					return
				}
				who = c.User.Name
			}
			i := s.Invites[c.Token]
			log(i.Org, "joined as %s, invited by %s for %s", i.Role, i.By, i.Note)
		}
	})
	return err
}

func accessChange(u state.User, x state.Access) string {
	was, role, disabled := u.Orgs[x.Org], state.Role(""), false
	role, disabled = was.Role, was.Disabled
	if x.Org == config.PlatformOrg {
		role, disabled = "", u.Disabled
		if u.Platform {
			role = state.Admin
		}
	}
	_, member := u.Orgs[x.Org]
	switch {
	case x.Grant && !member:
		return fmt.Sprintf("gave %s access as %s", u.Name, x.Role)
	case x.Remove:
		return "removed " + u.Name
	case x.Disabled && !disabled:
		return "disabled " + u.Name
	case disabled && !x.Disabled:
		return "enabled " + u.Name
	case x.Role == "" && x.Org == config.PlatformOrg:
		return "took the platform admin role from " + u.Name
	}
	return fmt.Sprintf("changed the role of %s from %s to %s", u.Name, cmp.Or(role, "none"), x.Role)
}

// prepareEdit turns an edit into the new configuration. Only the leader does
// this, so that whoever forwarded the edit cannot change anything else with it.
func (n *Node) prepareEdit(ctx context.Context, c *state.Command) error {
	var e config.Edit
	if err := json.Unmarshal(c.Edit, &e); err != nil {
		return errors.New("invalid request")
	}
	c.Org = e.Needs()
	var current []byte
	var err error
	n.fsm.view(func(s *state.State) {
		current, c.Base = s.Config, s.ConfigIndex
		if c.Actor != nil {
			err = s.May(c.Actor, c.Org, state.Admin)
		}
	})
	if err != nil {
		return err
	}
	if len(current) == 0 {
		return errors.New("there is no configuration yet: use wireping apply for the first one")
	}
	if c.Config, err = e.Make(current); err != nil {
		return err
	}
	c.Edit = nil
	return n.describe(ctx, c, current)
}

// describe adds what only the leader fills in about a new configuration.
func (n *Node) describe(ctx context.Context, c *state.Command, current []byte) error {
	cfg, err := config.Parse(c.Config)
	if err != nil {
		return err
	}
	c.Orgs, c.Audit = nil, nil
	for _, o := range cfg.Organizations {
		c.Orgs = append(c.Orgs, o.ID)
	}
	var who string
	n.fsm.view(func(s *state.State) { who = n.asker(ctx, c, s) })
	changes := config.Changes(current, c.Config)
	for i, ch := range changes {
		if i == maxLog {
			c.Audit = append(c.Audit, state.Entry{Who: who, Org: config.PlatformOrg, What: fmt.Sprintf("and %d more changes", len(changes)-i)})
			break
		}
		c.Audit = append(c.Audit, state.Entry{Who: who, Org: ch.Org, What: ch.What})
	}
	return n.everyoneReads(cfg)
}

// UserRequest is what the command line can ask about users.
type UserRequest struct {
	Name     string
	Password string // plain, only on the way to the node through its private socket
	Org      string // the platform's for a platform admin
	Role     state.Role
}

// UserInfo is what the command line shows. It never has a hash.
type UserInfo struct {
	Name               string
	Platform, Disabled bool
	Orgs               map[string]state.Member
}

func (n *Node) userAdd(ctx context.Context, r UserRequest) error {
	if err := checkUserName(r.Name); err != nil {
		return err
	}
	if _, err := n.userNamed(r.Name); err == nil {
		return fmt.Errorf("%w: let them into another organization with wireping user grant", state.Taken(r.Name))
	}
	hash, err := password.Hash(ctx, r.Password)
	if err != nil {
		return err
	}
	u := &state.User{Name: r.Name, Password: hash}
	if r.Org == config.PlatformOrg {
		u.Platform = true
	} else {
		u.Orgs = map[string]state.Member{r.Org: {Role: r.Role}}
	}
	return n.change(ctx, &state.Command{Op: state.OpUser, User: u})
}

func (n *Node) userPassword(ctx context.Context, r UserRequest) error {
	u, err := n.userNamed(r.Name)
	if err != nil {
		return err
	}
	hash, err := password.Hash(ctx, r.Password)
	if err != nil {
		return err
	}
	return n.change(ctx, &state.Command{Op: state.OpPassword, User: &state.User{ID: u.ID, Password: hash}})
}

// userAccess disables, enables or removes a whole account.
func (n *Node) userAccess(ctx context.Context, name string, disabled, remove bool) error {
	u, err := n.userNamed(name)
	if err != nil {
		return err
	}
	x := &state.Access{User: u.ID, Org: config.PlatformOrg, Disabled: disabled, Remove: remove}
	if u.Platform {
		x.Role = state.Admin
	}
	return n.change(ctx, &state.Command{Op: state.OpAccess, Access: x})
}

// userGrant lets somebody into another organization, or changes their role there.
func (n *Node) userGrant(ctx context.Context, r UserRequest) error {
	return n.membership(ctx, r.Name, state.Access{Org: r.Org, Role: r.Role, Grant: true})
}

// userRevoke takes somebody out of one organization.
func (n *Node) userRevoke(ctx context.Context, r UserRequest) error {
	return n.membership(ctx, r.Name, state.Access{Org: r.Org, Remove: true})
}

func (n *Node) membership(ctx context.Context, name string, x state.Access) error {
	u, err := n.userNamed(name)
	if err != nil {
		return err
	}
	if _, member := u.Orgs[x.Org]; x.Remove && !member {
		return fmt.Errorf("%s is not a member of %s", name, x.Org)
	}
	x.User = u.ID
	return n.change(ctx, &state.Command{Op: state.OpAccess, Access: &x})
}

func (n *Node) userNamed(name string) (u state.User, err error) {
	ok := false
	n.fsm.view(func(s *state.State) { u, ok = s.UserNamed(name) })
	if !ok {
		err = fmt.Errorf("no user named %q", name)
	}
	return u, err
}

func (n *Node) userList() []UserInfo {
	out := []UserInfo{}
	for _, u := range n.Users(config.PlatformOrg) {
		out = append(out, UserInfo{u.Name, u.Platform, u.Disabled, u.Orgs})
	}
	return out
}
