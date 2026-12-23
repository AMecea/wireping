package cluster

import (
	"slices"
	"testing"
	"time"

	"wireping/internal/store"
)

// Each node has only its own results. Asking any of them gives those of all,
// and says whose are missing.
func TestResultsOfAllNodes(t *testing.T) {
	t.Parallel()
	l := newLab(t, "master", "two", "three")
	site := newSite(t)
	if err := l.any().Apply(l.soon(), l.configYAML(site.URL)); err != nil {
		t.Fatal(err)
	}
	day := store.Period{From: time.Now().Truncate(time.Hour).Add(-23 * time.Hour), Step: time.Hour, Slots: 25} // the hour may end meanwhile
	missing := func(from string) (out []string) {
		for _, a := range l.nodes[from].node.Recent(l.soon(), "acme", day) {
			if a.Missing != "" {
				out = append(out, a.Node+" "+a.Missing)
			} else if a.Data["shop"] == nil || len(a.Data["shop"].Slots) == 0 {
				out = append(out, a.Node+" has no results")
			}
		}
		return out
	}
	for name := range l.nodes {
		l.eventually("results of all nodes on "+name, func() bool { return len(missing(name)) == 0 })
	}
	for _, a := range l.nodes["two"].node.History(l.soon(), "acme", "shop", day) {
		if a.Missing != "" || a.Data == nil || a.Data.Passed == nil || a.Data.Slots[0].Good == 0 {
			t.Errorf("history from %s: %+v", a.Node, a)
		}
	}
	for _, a := range l.nodes["two"].node.Recent(l.soon(), "other", day) {
		if a.Missing != "" || len(a.Data) != 0 {
			t.Errorf("another organization sees %+v", a)
		}
	}

	old := l.nodes["three"]
	old.stop()
	old.like = "old"
	l.run(old)
	l.eventually("the old node is online", func() bool { return l.leader().node.everyoneOnline("") == nil })
	if got := missing("two"); !slices.Equal(got, []string{"three " + OldVersion}) {
		t.Errorf("with an old node: %v", got)
	}

	l.hub.set(true, "three")
	if got := missing("two"); len(got) != 1 {
		t.Errorf("with an unreachable node: %v", got)
	}
	l.eventually("the node is known to be offline", func() bool {
		start := time.Now()
		got := missing("two")
		return slices.Equal(got, []string{"three " + Offline}) && time.Since(start) < askTimeout/4 // nobody waits for it any more
	})
}
