package config

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHardPatterns(t *testing.T) {
	hard := "(?:" + strings.Repeat("a?", 40) + "){900}!$"
	form := func(pattern string) error {
		_, err := (&Edit{Org: "acme", Check: &CheckForm{Name: "New", Type: TypeHTTP, Target: "https://example.com/", BodyMatches: pattern}}).Make([]byte(edited))
		return err
	}
	for pattern, want := range map[string]string{
		"": "", `"status":\s*"(ok|fine)"`: "", "(?i)welcome.{0,100}back": "", `^\p{L}{1,50}$`: "",
		hard: "repeats too much", strings.Repeat("(?:", 3) + "a{9}){9}){9})": "repeats too much", strings.Repeat("x", 600): "too long", "(": "not a valid",
	} {
		if err := form(pattern); (want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%.30q: %v, want %q", pattern, err, want)
		}
	}
	// One from a file of the node's owner still works, for as long as the check may take.
	var r Regexp
	if err := r.UnmarshalText([]byte(hard)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.MatchWithin(ctx, []byte(strings.Repeat("a", 1<<20))); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
	if ok, err := r.MatchWithin(context.Background(), []byte("aaa!")); !ok || err != nil {
		t.Errorf("%v, %v", ok, err)
	}
}

func TestOrganizationsCannotStoreTooMuch(t *testing.T) {
	current, big := []byte(edited), strings.Repeat("x", 100<<10)
	var err error
	saved := 0
	for i := range 5 {
		var next []byte
		if next, err = (&Edit{Org: "acme", Secret: &SecretEdit{Name: fmt.Sprint("s", i), Value: &big}}).Make(current); err != nil {
			break
		}
		current = next
		saved++
	}
	if saved != 2 || err == nil || !strings.Contains(err.Error(), "256 KB") {
		t.Errorf("saved %d: %v", saved, err)
	}
	if _, err := (&Edit{Org: "acme", Secret: &SecretEdit{Name: "s0"}}).Make(current); err != nil {
		t.Errorf("removing something: %v", err)
	}
	long := strings.Repeat("n", 101)
	if _, err := (&Edit{Org: "acme", Name: &long}).Make([]byte(edited)); err == nil {
		t.Error("a long name")
	}
}
