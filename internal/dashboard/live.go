package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"wireping/internal/state"
)

const (
	maxStreams = 40
	ownStreams = 8 // of one person
	lookEvery  = time.Second
	tellEvery  = 5 * time.Second  // results come in all the time
	tellAtMost = 15 * time.Second // other nodes have new ones that this node does not notice
)

var errFull = errors.New("too many pages are open, this one is updated less often")

// streamed is the result of a call that wrote its own answer.
var streamed = new(int)

// events tells a page when to load its data again. It never sends any itself.
func (s *server) events(c *call) (any, error) {
	done, ok := s.streams.enter(c.user.ID)
	if !ok {
		return nil, errFull
	}
	defer done()
	h := c.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no") // for nginx
	w := http.NewResponseController(c.w)
	tell := func(what string) bool {
		w.SetWriteDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c.w, "event: %s\ndata: 1\n\n", what)
		return w.Flush() == nil
	}
	shared, results := s.node.Changes()
	if !tell("ready") {
		return streamed, nil
	}
	last := time.Now()
	token := s.token(c.r)
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		select {
		case <-c.r.Context().Done():
			return streamed, nil
		case <-s.stop:
			return streamed, nil
		case <-tick.C:
		}
		// The session can end while the page is open.
		a, _, err := s.sessions.find(token)
		if err != nil || s.node.May(a, c.org, state.Viewer) != nil {
			tell("ended")
			return streamed, nil
		}
		nowShared, nowResults := s.node.Changes()
		quiet := time.Since(last)
		what := ""
		switch {
		case nowShared != shared:
			what = "state"
		case nowResults != results && quiet >= tellEvery || quiet >= tellAtMost:
			what = "results"
		default:
			continue
		}
		if !tell(what) {
			return streamed, nil
		}
		shared, results, last = nowShared, nowResults, time.Now()
	}
}

// crowd counts what is going on at the same time, over all and for each key.
type crowd struct {
	most, each int

	mu  sync.Mutex
	all int
	of  map[string]int
}

func newCrowd(most, each int) *crowd { return &crowd{most: most, each: each, of: map[string]int{}} }

// enter fails if there are too many already.
func (c *crowd) enter(key string) (leave func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.all >= c.most || c.of[key] >= c.each {
		return nil, false
	}
	c.all++
	c.of[key]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.all--
		if c.of[key]--; c.of[key] == 0 {
			delete(c.of, key)
		}
	}, true
}
