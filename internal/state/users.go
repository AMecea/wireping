package state

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"wireping/internal/config"
)

// accountOps came with format 2. Older versions would skip them and disagree with
// the others for good, so none is saved before all members know them.
var accountOps = []Op{OpEdit, OpUser, OpPassword, OpAccess, OpInvite, OpUninvite, OpAccept}

// Needs returns the format (see config.Format) that members must know for it.
func (o Op) Needs() int {
	if slices.Contains(accountOps, o) {
		return 2
	}
	return 0
}

const (
	maxAudit   = 2000
	maxUsers   = 5000
	maxMembers = 500 // of each organization
	maxInvites = 200 // for each organization
)

type Role string

const (
	Viewer Role = "viewer"
	Admin  Role = "admin"
)

// User is a person who can sign in. It is never changed in place.
type User struct {
	ID       string // never reused
	Name     string // unique
	Password string `json:",omitempty"` // only its hash
	Platform bool   `json:",omitempty"` // is an admin everywhere, and of the platform
	Disabled bool   `json:",omitempty"`
	Orgs     map[string]Member
	Epoch    int // sessions from before its last change are over
	Created  time.Time
}

// Member is what a person may do in one organization.
type Member struct {
	Role     Role
	Disabled bool `json:",omitempty"`
}

// Invite lets somebody without an account, or with one, become a member.
type Invite struct {
	ID    string // for lists, tells nothing about the link
	Hash  string // of the secret in the link
	Org   string
	Role  Role
	Note  string // who it is for
	By    string
	From  string // ID of the same person: without their rights, the link stops working
	Until time.Time
}

// Entry is a line of the audit log.
type Entry struct {
	At   time.Time
	Who  string
	Org  string
	What string
}

// Actor is the person who asks for a change. Commands without one come from the
// command line, which only the owner of a machine can use, or from a node.
type Actor struct {
	User  string // ID
	Epoch int
}

// Access changes what somebody may do. In the platform's organization it is
// about the whole account.
type Access struct {
	User     string // ID
	Org      string
	Role     Role // empty keeps it, or ends the rights on the platform
	Disabled bool
	Remove   bool
	Grant    bool // for somebody who is not a member yet, only by platform admins
}

// ErrSignIn means that a person has to sign in again.
var ErrSignIn = errors.New("sign in again")

// ErrRole means that a person may see an organization, but not do this.
var ErrRole = errors.New("only an admin can do this")

// ErrNoOrg also stands for organizations that do exist, but not for this person.
var ErrNoOrg = errors.New("no such organization")

// Who returns the person behind a request, unless their access has ended.
func (s *State) Who(a *Actor) (User, error) {
	u, ok := s.Users[a.User]
	if !ok || u.Disabled || u.Epoch != a.Epoch {
		return User{}, ErrSignIn
	}
	return u, nil
}

// Role returns what a person may do in an organization, empty for nothing.
func (u User) Role(org string) Role {
	if u.Platform {
		return Admin
	}
	if m := u.Orgs[org]; org != config.PlatformOrg && !m.Disabled {
		return m.Role
	}
	return ""
}

// May tells whether a person has a role in an organization. This is the only
// place that decides it, for looking at something as well as for changes.
func (s *State) May(a *Actor, org string, need Role) error {
	u, err := s.Who(a)
	if err != nil {
		return err
	}
	switch role := u.Role(org); {
	case role == "":
		return ErrNoOrg
	case need == Admin && role != Admin:
		return ErrRole
	}
	return nil
}

// UserNamed finds somebody by name.
func (s *State) UserNamed(name string) (User, bool) {
	for _, u := range s.Users {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

// accounts applies the operations of Format 2.
func (s *State) accounts(index uint64, c *Command) error {
	s.Format = max(s.Format, 2)
	needs := func(org string) error {
		if c.Actor == nil {
			return nil
		}
		return s.May(c.Actor, org, Admin)
	}
	switch c.Op {
	case OpEdit:
		if err := needs(c.Org); err != nil {
			return err
		}
		if c.Base != s.ConfigIndex {
			return ErrMeanwhile
		}
		s.Config, s.ConfigIndex, s.ConfigEdited = c.Config, index, index
		s.keepMembersOf(c.Orgs)
	case OpUser:
		if c.Actor != nil {
			return errors.New("users are added with an invitation")
		}
		_, err := s.addUser(*c.User, c.At)
		return err
	case OpPassword:
		u, ok := s.Users[c.User.ID]
		if !ok {
			return errNoUser
		}
		if c.Actor != nil {
			if _, err := s.Who(c.Actor); err != nil {
				return err
			}
			if c.Actor.User != u.ID {
				return errors.New("only the command line can change the password of somebody else")
			}
		}
		u.Password = c.User.Password
		u.Epoch++
		s.Users[u.ID] = u
	case OpAccess:
		org := c.Access.Org
		if c.Access.Grant { // other admins would find out who exists elsewhere, so they send a link
			org = config.PlatformOrg
		}
		if err := needs(org); err != nil {
			return err
		}
		if c.Actor != nil && c.Actor.User == c.Access.User {
			return errors.New("you cannot change your own access")
		}
		if err := s.access(*c.Access); err != nil {
			return err
		}
		// Nobody comes back with a link that they kept.
		maps.DeleteFunc(s.Invites, func(_ string, i Invite) bool {
			u, ok := s.Users[i.From]
			return i.From != "" && (!ok || u.Disabled || u.Role(i.Org) != Admin)
		})
	case OpInvite:
		if err := needs(c.Invite.Org); err != nil {
			return err
		}
		count := 0
		for _, i := range s.Invites {
			if i.Org == c.Invite.Org {
				count++
			}
		}
		if count >= maxInvites {
			return errors.New("too many open invitations: cancel some of them")
		}
		s.Invites[c.Invite.Hash] = *c.Invite
	case OpUninvite:
		if err := needs(c.Invite.Org); err != nil {
			return err
		}
		for hash, i := range s.Invites {
			if i.ID == c.Invite.ID && i.Org == c.Invite.Org {
				delete(s.Invites, hash)
				return nil
			}
		}
		return errors.New("no such invitation")
	case OpAccept:
		return s.accept(c)
	}
	return nil
}

var errNoUser = errors.New("no such user")

// Invited finds the invitation for a secret.
func (s *State) Invited(hash string, now time.Time) (Invite, error) {
	i, ok := s.Invites[hash]
	if !ok || subtle.ConstantTimeCompare([]byte(i.Hash), []byte(hash)) != 1 || now.After(i.Until) {
		return Invite{}, errors.New("this invitation is not valid: it was already used, was cancelled or has expired")
	}
	return i, nil
}

func (s *State) accept(c *Command) error {
	i, err := s.Invited(c.Token, c.At)
	if err != nil {
		return err
	}
	var u User
	if c.Actor != nil {
		if u, err = s.Who(c.Actor); err != nil {
			return err
		}
		if u.Orgs[i.Org].Disabled {
			return errors.New("your access to this organization is disabled, and only its admins can change that")
		} else if u.Role(i.Org) != "" {
			return errors.New("you are already a member")
		}
	} else {
		u = User{Name: c.User.Name, Password: c.User.Password}
	}
	u.Orgs = maps.Clone(u.Orgs)
	if u.Orgs == nil {
		u.Orgs = map[string]Member{}
	}
	if i.Org == config.PlatformOrg {
		u.Platform = true
	} else if err := s.room(i.Org); err != nil {
		return err
	} else {
		u.Orgs[i.Org] = Member{Role: i.Role}
	}
	if c.Actor != nil {
		s.Users[u.ID] = u
	} else if _, err := s.addUser(u, c.At); err != nil {
		return err
	}
	delete(s.Invites, c.Token)
	return nil
}

// room says if an organization has too many members for another one.
func (s *State) room(org string) error {
	count := 0
	for _, u := range s.Users {
		if _, member := u.Orgs[org]; member {
			count++
		}
	}
	if count >= maxMembers {
		return fmt.Errorf("an organization can have %d members", maxMembers)
	}
	return nil
}

// Taken is the error for a name that somebody else has.
func Taken(name string) error { return fmt.Errorf("the name %s is already taken", name) }

func (s *State) addUser(u User, at time.Time) (User, error) {
	if _, taken := s.UserNamed(u.Name); taken {
		return u, Taken(u.Name)
	}
	if len(s.Users) >= maxUsers {
		return u, errors.New("there are too many users")
	}
	s.NextUser++
	u.ID, u.Created, u.Epoch, u.Disabled = fmt.Sprintf("u%d", s.NextUser), at, 1, false
	if u.Orgs == nil {
		u.Orgs = map[string]Member{}
	}
	s.Users[u.ID] = u
	return u, nil
}

func (s *State) access(a Access) error {
	u, ok := s.Users[a.User]
	if !ok {
		return errNoUser
	}
	u.Orgs = maps.Clone(u.Orgs)
	if a.Org == config.PlatformOrg {
		u.Epoch++
		if u.Platform && !u.Disabled && (a.Role != Admin || a.Disabled || a.Remove) && !s.otherPlatformAdmin(u.ID) {
			return errors.New("this is the last platform admin")
		}
		u.Platform, u.Disabled = a.Role == Admin, a.Disabled
		if a.Remove {
			delete(s.Users, u.ID)
			return nil
		}
		s.Users[u.ID] = u
		return nil
	}
	m, ok := u.Orgs[a.Org]
	was := m
	switch {
	case a.Grant:
		if !ok {
			if err := s.room(a.Org); err != nil {
				return err
			}
		}
		u.Orgs[a.Org] = Member{Role: a.Role}
	case !ok:
		return errNoUser
	case a.Remove:
		delete(u.Orgs, a.Org)
		if len(u.Orgs) == 0 && !u.Platform { // nobody else would see this account any more
			delete(s.Users, u.ID)
			return nil
		}
	default:
		if a.Role != "" {
			m.Role = a.Role
		}
		m.Disabled = a.Disabled
		u.Orgs[a.Org] = m
	}
	// Each request looks at the rights of that moment, so whoever loses one
	// organization stays signed in for the others. Repeating a change must not sign
	// anybody out, nor may an organization do that to a platform admin.
	if now := u.Orgs[a.Org]; ok && !a.Remove && now != was && !u.Platform {
		u.Epoch++
	}
	s.Users[u.ID] = u
	return nil
}

func (s *State) otherPlatformAdmin(than string) bool {
	for _, u := range s.Users {
		if u.Platform && !u.Disabled && u.ID != than {
			return true
		}
	}
	return false
}

// keepMembersOf forgets who belonged to organizations that are gone. A new one
// with the same ID could belong to somebody else.
func (s *State) keepMembersOf(orgs []string) {
	gone := func(org string) bool { return org != config.PlatformOrg && !slices.Contains(orgs, org) }
	for id, u := range s.Users {
		left := maps.Clone(u.Orgs)
		maps.DeleteFunc(left, func(org string, _ Member) bool { return gone(org) })
		if len(left) != len(u.Orgs) {
			u.Orgs = left
			s.Users[id] = u
		}
	}
	maps.DeleteFunc(s.Invites, func(_ string, i Invite) bool { return gone(i.Org) })
}

// record adds to the audit log, once all members have one.
func (s *State) record(at time.Time, entries []Entry) {
	if s.Format < 2 {
		return
	}
	for _, e := range entries {
		e.At = at
		s.Audit = append(s.Audit, e)
	}
	for len(s.Audit) > maxAudit {
		count := map[string]int{}
		for _, e := range s.Audit {
			count[e.Org]++
		}
		org := fullest(count)
		i := slices.IndexFunc(s.Audit, func(e Entry) bool { return e.Org == org })
		s.Audit = slices.Delete(slices.Clone(s.Audit), i, i+1)
	}
}

// fullest returns the organization that has the most of something, and has to
// lose some when there is too much. So none can push out what others have.
func fullest(count map[string]int) (org string) {
	for o, n := range count {
		if n > count[org] || n == count[org] && o < org {
			org = o
		}
	}
	return org
}
