package password

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPasswords(t *testing.T) {
	ctx := context.Background()
	hash, err := Hash(ctx, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := Hash(ctx, "correct horse"); again == hash || !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") || !IsHash(hash) {
		t.Errorf("hash %s", hash)
	}
	for _, tc := range []struct {
		hash, password string
		want           bool
	}{
		{hash, "correct horse", true},
		{hash, "correct horse ", false},
		{hash, "", false},
		{hash, strings.Repeat("x", 1<<20), false},
		{"", "correct horse", false},
		{"$argon2id$v=19$m=99999999,t=2,p=1$AAAA$AAAA", "correct horse", false},
	} {
		if got, err := Matches(ctx, tc.hash, tc.password); got != tc.want || err != nil {
			t.Errorf("%.20q with %.40q: %v, %v", tc.password, tc.hash, got, err)
		}
	}
	for password, ok := range map[string]bool{"elevenchars": false, "twelve chars": true, "țțțțțțțțțțțț": true, "țțțțțțțțțțț": false, strings.Repeat("x", 257): false} {
		if _, err := Hash(ctx, password); (err == nil) != ok {
			t.Errorf("%.20q: %v", password, err)
		}
	}
}

// The time must not tell whether somebody has an account.
func TestUnknownUsersTakeAsLong(t *testing.T) {
	ctx := context.Background()
	hash, _ := Hash(ctx, "correct horse")
	measure := func(hash string) time.Duration {
		var all []time.Duration
		for range 15 {
			start := time.Now()
			Matches(ctx, hash, "wrong password")
			all = append(all, time.Since(start))
		}
		slices.Sort(all)
		return all[len(all)/2]
	}
	known, unknown := measure(hash), measure("")
	if r := float64(known) / float64(unknown); r < 0.7 || r > 1.4 {
		t.Errorf("known users take %s, unknown ones %s", known, unknown)
	}
}

// Each hash needs 19 MB, so a crowd has to queue, and a large one is sent away.
func TestFewHashesAtOnce(t *testing.T) {
	turn <- struct{}{}
	var wg sync.WaitGroup
	refused := make(chan error, 100)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	for range 100 {
		wg.Go(func() {
			if _, err := Matches(ctx, "", "x"); err != nil {
				refused <- err
			}
		})
	}
	wg.Wait()
	<-turn
	if len(refused) != 100 { // nobody had a turn
		t.Errorf("%d of 100 were refused", len(refused))
	}
	if err := <-refused; !errors.Is(err, ErrBusy) {
		t.Error(err)
	}
}

func BenchmarkHash(b *testing.B) {
	for b.Loop() {
		Hash(context.Background(), "correct horse")
	}
}
