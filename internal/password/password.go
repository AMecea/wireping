// Package password hashes passwords with argon2id.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// OWASP's first choice. The memory is what makes guessing expensive, and it has
// to fit next to everything else that a node does, so hashes are made one after
// the other.
const (
	memory  = 19 << 10 // in KB
	passes  = 2
	size    = 32
	Least   = 12  // characters
	most    = 256 // bytes
	patient = 10 * time.Second
	waiting = 16
)

var (
	turn  = make(chan struct{}, 1)
	queue = make(chan struct{}, waiting)
	code  = base64.RawStdEncoding
)

// ErrBusy means that too many people are signing in at once.
var ErrBusy = errors.New("too many people are signing in right now, try again in a moment")

// Check says what is wrong with a new password.
func Check(password string) error {
	switch {
	case utf8.RuneCountInString(password) < Least:
		return fmt.Errorf("a password needs at least %d characters", Least)
	case len(password) > most:
		return errors.New("this password is too long")
	}
	return nil
}

func key(ctx context.Context, password string, salt []byte, memory, passes uint32) ([]byte, error) {
	select {
	case queue <- struct{}{}:
		defer func() { <-queue }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, patient)
	defer cancel()
	select {
	case turn <- struct{}{}:
		defer func() { <-turn }()
	case <-ctx.Done():
		return nil, ErrBusy
	}
	k := argon2.IDKey([]byte(password), salt, passes, memory, 1, size)
	debug.FreeOSMemory() // or the process keeps the memory of several hashes for minutes
	return k, nil
}

// Hash returns what to store for a password.
func Hash(ctx context.Context, password string) (string, error) {
	if err := Check(password); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	k, err := key(ctx, password, salt, memory, passes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=1$%s$%s", argon2.Version, memory, passes, code.EncodeToString(salt), code.EncodeToString(k)), nil
}

// IsHash tells whether s came from Hash, or from one with other costs.
func IsHash(s string) bool { _, _, _, _, ok := parse(s); return ok }

func parse(s string) (m, t uint32, salt, want []byte, ok bool) {
	part := strings.Split(s, "$")
	if len(part) != 6 || part[1] != "argon2id" || part[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return
	}
	if n, err := fmt.Sscanf(part[3], "m=%d,t=%d,p=1", &m, &t); n != 2 || err != nil || m < 8 || m > 64<<10 || t < 1 || t > 10 {
		return
	}
	var err1, err2 error
	salt, err1 = code.DecodeString(part[4])
	want, err2 = code.DecodeString(part[5])
	return m, t, salt, want, err1 == nil && err2 == nil && len(want) == size
}

// Matches compares a password with a hash. Without a hash it does the same work
// and says no, so that the time does not tell who has an account.
func Matches(ctx context.Context, hash, password string) (bool, error) {
	if len(password) > most {
		password = password[:most+1] // cannot match, because Hash refuses it
	}
	m, t, salt, want, ok := parse(hash)
	if !ok {
		m, t, salt, want = memory, passes, make([]byte, 16), make([]byte, size)
	}
	got, err := key(ctx, password, salt, m, t)
	return subtle.ConstantTimeCompare(got, want) == 1 && ok && err == nil, err
}
