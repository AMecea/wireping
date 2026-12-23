package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"wireping/internal/state"
)

const (
	maxStreams = 40
	lookEvery  = time.Second
	tellEvery  = 5 * time.Second  // results come in all the time
	tellAtMost = 15 * time.Second // other nodes have new ones that this node does not notice
)

var errFull = errors.New("too many pages are open, this one is updated less often")

// streamed is the result of a call that wrote its own answer.
var streamed = new(int)

// events tells a page when to load its data again. It never sends any itself.
func (s *server) events(c *call) (any, error) {
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
	default:
		return nil, errFull
	}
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
