package limit

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Now()
	l := New(3, time.Minute)
	l.Now = func() time.Time { return now }
	for range 3 {
		if l.Take("a") != 0 {
			t.Fatal("refused too early")
		}
	}
	if wait := l.Take("a"); wait != time.Minute {
		t.Errorf("wait %s", wait)
	}
	if l.Take("b") != 0 {
		t.Error("one key uses up the tries of another")
	}
	for range 100 {
		l.Take("a") // refused tries must not make it longer
	}
	now = now.Add(time.Minute)
	if l.Take("a") != 0 || l.Take("a") == 0 {
		t.Error("a minute should give back one try")
	}
	l.Give("a")
	if l.Take("a") != 0 {
		t.Error("a returned try is lost")
	}
	for i := range 3 * maxKeys {
		l.Take(fmt.Sprint(i))
	}
	if len(l.full) > maxKeys+1 {
		t.Errorf("%d keys in memory", len(l.full))
	}
}
