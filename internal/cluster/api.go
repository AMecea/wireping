package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/hashicorp/raft"

	"wireping/internal/state"
)

const maxBody = 8 << 20

var quiet = log.New(io.Discard, "", 0)

type peerKey struct{}

// remoteOps are the changes other nodes may ask the leader for. The rest is
// decided by the leader itself.
var remoteOps = []state.Op{state.OpConfig, state.OpToken, state.OpJoin, state.OpNode, state.OpRemove, state.OpRotate,
	state.OpSent, state.OpFailed, state.OpRetry}

// apiHandler serves the other nodes. The connection has already proved which
// member is asking.
func (n *Node) apiHandler() http.Handler {
	mux := http.NewServeMux()
	handle(mux, "POST /command", func(ctx context.Context, c state.Command) (any, error) {
		if !slices.Contains(remoteOps, c.Op) {
			return nil, errors.New("not allowed")
		}
		if c.Op == state.OpNode && (c.Node == nil || c.Node.ID != peerID(ctx)) {
			return nil, errors.New("a node can only change its own record")
		}
		if n.raft.State() != raft.Leader {
			return nil, retryable{errNoLeader}
		}
		return n.commit(ctx, &c)
	})
	handle(mux, "POST /report", func(ctx context.Context, r report) (any, error) { return n.leader.receive(peerID(ctx), r), nil })
	handle(mux, "POST /health", func(context.Context, struct{}) (any, error) { return n.health(), nil })
	handle(mux, "POST /warn", func(ctx context.Context, w warning) (any, error) { return nil, n.record(ctx, peerID(ctx), w) })
	handle(mux, "POST /gossip", func(ctx context.Context, g gossip) (any, error) {
		n.learn(peerID(ctx), g)
		return n.gossip(), nil
	})
	return mux
}

func peerID(ctx context.Context) string { return ctx.Value(peerKey{}).(*peerConn).peer }

// handle registers a JSON endpoint.
func handle[T any](mux *http.ServeMux, pattern string, f func(context.Context, T) (any, error)) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		var in T
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		out, err := f(ctx, in)
		var again retryable
		if errors.As(err, &again) {
			http.Error(w, err.Error(), http.StatusMisdirectedRequest)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
}
