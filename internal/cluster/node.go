package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"wireping/internal/config"
	"wireping/internal/monitor"
	"wireping/internal/notify"
	"wireping/internal/pki"
	"wireping/internal/state"
	"wireping/internal/store"
)

// Timing can be shortened for tests.
type Timing struct {
	Election  time.Duration // without a leader for this long, elect another
	Lease     time.Duration // a leader without a majority for this long steps down
	Commit    time.Duration // how soon followers learn that a change is final
	Judge     time.Duration
	Heartbeat time.Duration // reports to the leader, upkeep of links
	Live      time.Duration // without a report for this long, a node has no vote
	Offline   time.Duration // and then it is reported as offline
	Replace   time.Duration // and then another node takes its place in the majority
	Claim     time.Duration // a message not sent by then is sent again
	KeySwitch time.Duration // from the decision to change a key to the change
}

func DefaultTiming() Timing {
	return Timing{Election: 4 * time.Second, Lease: 2 * time.Second, Commit: 500 * time.Millisecond, Judge: time.Second,
		Heartbeat: 5 * time.Second, Live: 20 * time.Second, Offline: time.Minute, Replace: 10 * time.Minute, Claim: 30 * time.Second, KeySwitch: 2 * time.Second}
}

type Options struct {
	Dir       string
	Version   string
	Network   Network           // nil on a single node
	Transport http.RoundTripper // for notifications, nil for the default
	Timing    Timing

	like string // for tests: "old" behaves like a version without accounts and the dashboard
}

type Node struct {
	id   Identity
	opt  Options
	cert tls.Certificate
	ca   *x509.CertPool
	lock *os.File

	raft   *raft.Raft
	logs   *raftboltdb.BoltStore
	fsm    *fsm
	store  *store.Store
	sched  *monitor.Scheduler
	sender *notify.Sender

	api        *http.Client // to other nodes
	direct     *http.Client // the same, never through a relay
	raftConns  chan net.Conn
	apiConns   chan net.Conn
	handshakes chan struct{}
	relays     chan struct{}
	stopped    chan struct{} // closed when Run ends
	changedCh  chan struct{} // state changed, for the config loop
	linksCh    chan struct{} // members changed, for the link loop
	removed    chan struct{}
	restart    chan struct{}

	formats sync.Mutex // see commitOnce
	tests   *tests

	mu         sync.Mutex
	conns      map[*peerConn]bool
	paths      map[string]*path
	infos      map[string]info
	suspicions map[string]suspects
	joins      map[string]int // attempts per address in this minute
	saved      members
	before     uint64 // last change that this node had when it was started
	cfg        *config.Config
	cfgIndex   uint64
	seq        int64 // identifies this node's latest votes
	links      linkState
	addresses  map[string]string // content of addressFile

	leader leaderState
}

// Open loads a node from disk and starts its part of the log.
func Open(opt Options) (*Node, error) {
	n := &Node{opt: opt, raftConns: make(chan net.Conn), apiConns: make(chan net.Conn), handshakes: make(chan struct{}, maxHandshakes),
		relays: make(chan struct{}, maxRelayed), stopped: make(chan struct{}), changedCh: make(chan struct{}, 1), linksCh: make(chan struct{}, 1),
		removed: make(chan struct{}), restart: make(chan struct{}, 1), conns: map[*peerConn]bool{}, paths: map[string]*path{}, infos: map[string]info{},
		suspicions: map[string]suspects{}, joins: map[string]int{}, tests: newTests()}
	if err := readJSON(opt.Dir, identityFile, &n.id); err != nil {
		return nil, err
	}
	var err error
	if n.cert, err = tls.X509KeyPair(append(n.id.Cert, n.id.CA...), n.id.Key); err != nil {
		return nil, err
	}
	n.ca = x509.NewCertPool()
	n.ca.AppendCertsFromPEM(n.id.CA)
	if err := readJSON(opt.Dir, membersFile, &n.saved); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := readJSON(opt.Dir, addressFile, &n.addresses); err != nil {
		n.addresses = map[string]string{} // only a shortcut
	}
	// Two processes with the same identity would vote twice.
	if n.lock, err = os.OpenFile(filepath.Join(opt.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(n.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		n.lock.Close()
		return nil, fmt.Errorf("another WirePing is already using %s", opt.Dir)
	}
	if err := n.open(); err != nil {
		n.close()
		return nil, err
	}
	return n, nil
}

func (n *Node) open() (err error) {
	if n.store, err = store.Open(n.opt.Dir); err != nil {
		return err
	}
	n.sched = monitor.NewScheduler(n.id.Name, n.store)
	n.sender = notify.New((*queue)(n), n.opt.Timing.Claim)
	if n.opt.Transport != nil {
		n.sender.SetTransport(n.opt.Transport)
	}
	n.api = n.httpClient(func(ctx context.Context, id string) (net.Conn, error) { return n.dial(ctx, id, protoAPI) })
	n.direct = n.httpClient(func(ctx context.Context, id string) (net.Conn, error) {
		m, ok := n.members()[id]
		if !ok {
			return nil, errRemoved
		}
		return n.dialDirect(ctx, m, protoAPI)
	})
	n.fsm = &fsm{key: n.id.ClusterKey, st: state.New(), changed: n.stateChanged}

	dir := filepath.Join(n.opt.Dir, "raft")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if n.logs, err = raftboltdb.New(raftboltdb.Options{Path: filepath.Join(dir, "log.db")}); err != nil {
		return err
	}
	logger := hclog.New(&hclog.LoggerOptions{Name: "raft", Level: hclog.Error, Output: &raftLog{last: map[string]time.Time{}}})
	snapshots, err := raft.NewFileSnapshotStoreWithLogger(dir, 2, logger)
	if err != nil {
		return err
	}
	t := n.opt.Timing
	conf := raft.DefaultConfig()
	conf.LocalID, conf.Logger = raft.ServerID(n.id.ID), logger
	conf.HeartbeatTimeout, conf.ElectionTimeout, conf.LeaderLeaseTimeout, conf.CommitTimeout = t.Election, t.Election, t.Lease, t.Commit
	conf.TrailingLogs, conf.SnapshotThreshold, conf.SnapshotInterval = 200, 200, 10*time.Minute // a change of the configuration holds all of it
	transport := raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{
		Stream:  raftStream{listener{n.raftConns, n.stopped, nodeAddr(n.id.ID)}, n},
		MaxPool: 2, Timeout: 10 * time.Second, Logger: logger,
		MaxRPCsInFlight: 1, // sending ahead gains nothing at this volume, and can block forever during a shutdown
	})
	started, err := raft.HasExistingState(n.logs, n.logs, snapshots)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(n.opt.Dir, genesisFile)); err == nil && !started {
		self := raft.Server{ID: conf.LocalID, Address: raft.ServerAddress(n.id.ID)}
		if err := raft.BootstrapCluster(conf, n.logs, n.logs, snapshots, transport, raft.Configuration{Servers: []raft.Server{self}}); err != nil {
			return err
		}
	}
	if n.before, err = n.logs.LastIndex(); err != nil {
		return err
	}
	n.raft, err = raft.NewRaft(conf, n.fsm, n.logs, n.logs, snapshots, transport)
	return err
}

// raftLog passes on raft's errors, but not every few seconds while a node is
// offline: each kind once in ten minutes.
type raftLog struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *raftLog) Write(b []byte) (int, error) {
	_, msg, _ := strings.Cut(strings.TrimSpace(string(b)), "raft: ")
	kind, _, _ := strings.Cut(msg, ":")
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.last[kind]) > 10*time.Minute {
		l.last[kind] = time.Now()
		slog.Warn("raft: " + msg)
	}
	return len(b), nil
}

func (n *Node) close() {
	if n.raft != nil {
		n.raft.Shutdown().Error()
	}
	if n.logs != nil {
		n.logs.Close()
	}
	if n.store != nil {
		n.store.Close()
	}
	n.lock.Close()
}

// ErrStarting means that a node cannot tell yet who may do what.
var ErrStarting = errors.New("this node was just started and does not hear from the others yet, try again in a moment")

// Ready tells whether the node knows at least what it knew before it was
// started. Until it hears from the leader, it only has an old copy, in which
// people can still have the access that they have lost since.
func (n *Node) Ready() bool {
	applied := n.raft.AppliedIndex()
	return applied > 0 && applied >= min(n.before, n.raft.LastIndex())
}

// ID returns the node's permanent ID.
func (n *Node) ID() string { return n.id.ID }

func (n *Node) Name() string { return n.id.Name }

// ErrRestart means that Run ended because the node has to be opened again.
var ErrRestart = errors.New("restart needed")

// ErrRemoved means that this node is no longer part of the cluster.
var ErrRemoved = errors.New("this node was removed from the cluster")

// Run takes part in the cluster until ctx ends or the node is removed.
func (n *Node) Run(ctx context.Context) error {
	defer n.close()
	if _, ok := n.saved.Nodes[n.id.ID]; !ok && n.saved.Nodes != nil {
		close(n.stopped)
		return ErrRemoved
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	work := func(f func(context.Context)) { wg.Go(func() { f(ctx) }) }

	server := &http.Server{Handler: n.apiHandler(), ReadHeaderTimeout: 10 * time.Second, ErrorLog: quiet,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, peerKey{}, c.(*peerConn))
		}}
	go server.Serve(listener{n.apiConns, n.stopped, nodeAddr(n.id.ID)})
	defer server.Close()
	if n.opt.Network != nil {
		work(n.accept)
		work(n.keepLinks)
	}
	if n.id.Listen != "" {
		l, err := net.Listen("tcp", n.id.Listen)
		if err != nil {
			close(n.stopped)
			return err
		}
		gateway := n.gateway()
		go gateway.ServeTLS(l, "", "")
		defer gateway.Close()
	}
	work(n.follow)
	work(n.report)
	work(n.prune)
	leading := make(chan struct{})
	go func() { n.watchLeadership(ctx); close(leading) }()
	slog.Info("started", "node", n.id.Name, "id", n.id.ID, "network", n.id.Network, "data", n.opt.Dir)

	var err error
	select {
	case <-ctx.Done():
	case <-n.removed:
		err = ErrRemoved
	case <-n.restart:
		err = ErrRestart
	}
	cancel()
	n.sched.Stop()
	<-leading // messages being sent finish first, so they are not repeated
	if n.raft.State() == raft.Leader && len(n.members()) > 1 {
		n.raft.LeadershipTransfer().Error() // quicker than waiting for an election
	}
	wg.Wait()
	close(n.stopped)
	n.closeConns(func(*peerConn) bool { return true })
	slog.Info("stopped")
	return err
}

func (n *Node) prune(ctx context.Context) {
	for tick := time.Tick(time.Hour); ; {
		if err := n.store.Prune(time.Now()); err != nil {
			slog.Error("cannot remove old data", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
	}
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (n *Node) stateChanged() { signal(n.changedCh) }

// members returns the current member list, or the one from before a restart
// while the log is still behind it.
func (n *Node) members() (out map[string]state.Node) {
	n.mu.Lock()
	saved := n.saved
	n.mu.Unlock()
	n.fsm.view(func(s *state.State) {
		if saved.Index > s.NodesIndex {
			out = saved.Nodes
		} else {
			out = maps.Clone(s.Nodes)
		}
	})
	return out
}

// follow applies changes of the shared state to this node.
func (n *Node) follow(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.changedCh:
		}
		var m members
		var raw []byte
		var cfgIndex uint64
		n.mu.Lock()
		seen, savedIndex := n.cfgIndex, n.saved.Index
		n.mu.Unlock()
		n.fsm.view(func(s *state.State) {
			if s.NodesIndex > savedIndex {
				m = members{s.NodesIndex, maps.Clone(s.Nodes)}
			}
			if s.ConfigIndex != seen {
				raw, cfgIndex = s.Config, s.ConfigIndex
			}
		})
		if m.Nodes != nil {
			if err := writeJSON(n.opt.Dir, membersFile, m); err != nil {
				slog.Error("cannot save the member list", "error", err)
			}
			n.mu.Lock()
			n.saved = m
			cfg := n.cfg
			n.mu.Unlock()
			if _, ok := m.Nodes[n.id.ID]; !ok {
				close(n.removed)
				return
			}
			// A removed node may do nothing any more. Only its copy of the log
			// stays connected a moment longer, so that it hears of its removal.
			n.closeConns(func(c *peerConn) bool { _, ok := m.Nodes[c.peer]; return !ok && c.proto != protoRaft })
			signal(n.linksCh)
			if cfg != nil {
				n.sched.Apply(cfg, len(m.Nodes))
			}
		}
		if raw != nil {
			cfg, err := config.Parse(raw)
			if err != nil {
				slog.Error("cannot use the new configuration, keeping the old one; is this node up to date?", "error", err)
			}
			n.mu.Lock()
			n.cfgIndex = cfgIndex
			if err == nil {
				n.cfg = cfg
			}
			n.mu.Unlock()
			if err == nil {
				slog.Info("configuration applied", "index", cfgIndex)
				n.sched.Apply(cfg, len(n.members()))
			}
		}
	}
}

// config returns the configuration in the shared state, or the last valid one.
// Right after a start or a change, follow has not loaded it yet. Alerts must not
// wait for that, or be given up because their destination seems to be gone.
func (n *Node) config() *config.Config {
	n.mu.Lock()
	cfg, seen := n.cfg, n.cfgIndex
	n.mu.Unlock()
	var raw []byte
	n.fsm.view(func(s *state.State) {
		if s.ConfigIndex != seen {
			raw = s.Config
		}
	})
	if raw != nil {
		if latest, err := config.Parse(raw); err == nil {
			return latest
		}
	}
	return cfg
}

var errNoLeader = errors.New("no leader")

// retryable marks errors after which another attempt, perhaps with another
// leader, can succeed.
type retryable struct{ error }

// Do changes the shared state. It can be called on any node, and returns once a
// majority has saved the change. It waits for a leader until ctx ends.
func (n *Node) Do(ctx context.Context, c *state.Command) (state.Result, error) {
	for {
		res, err := n.try(ctx, c)
		var again retryable
		if err == nil && res.Error != "" {
			return res, errors.New(res.Error)
		} else if err == nil || !errors.As(err, &again) {
			return res, err
		}
		select {
		case <-ctx.Done():
			return res, fmt.Errorf("not saved, because no majority of the nodes can be reached (%w)", again.error)
		case <-time.After(n.opt.Timing.Election / 20):
		}
	}
}

func (n *Node) try(ctx context.Context, c *state.Command) (res state.Result, err error) {
	if n.raft.State() == raft.Leader {
		if len(n.members()) == 0 { // the first node of a new cluster is not in the log yet
			return res, retryable{errNoLeader}
		}
		return n.commit(ctx, c)
	}
	_, id := n.raft.LeaderWithID()
	if id == "" || string(id) == n.id.ID {
		return res, retryable{errNoLeader}
	}
	err = n.post(ctx, n.api, string(id), "/command", c, &res)
	return res, err
}

// commit saves a change as the leader.
func (n *Node) commit(ctx context.Context, c *state.Command) (res state.Result, err error) {
	for range 5 { // an edit is made again if another change was quicker
		res, err = n.commitOnce(ctx, c)
		if err != nil || c.Op != state.OpEdit || res.Error != state.ErrMeanwhile.Error() {
			break
		}
	}
	return res, err
}

func (n *Node) commitOnce(ctx context.Context, c *state.Command) (res state.Result, err error) {
	cmd := *c // the caller may use it again
	if c.Op.Needs() > 0 || c.Op == state.OpJoin {
		n.formats.Lock() // an older version must not join while the others start to use something new
		defer n.formats.Unlock()
	}
	if err := n.prepare(ctx, &cmd); err != nil {
		return res, err
	}
	cmd.At = time.Now().UTC()
	b, err := json.Marshal(cmd)
	if err != nil {
		return res, err
	}
	if b, err = pki.Seal(n.id.ClusterKey, b); err != nil {
		return res, err
	}
	f := n.raft.Apply(b, 5*time.Second)
	if err := f.Error(); err != nil {
		return res, retryable{err}
	}
	return f.Response().(state.Result), nil
}

// errUnknownPath means that the other node runs a version without this request.
var errUnknownPath = errors.New("that node runs an older version: update it")

// post sends a request to another node. All of them can safely be repeated.
func (n *Node) post(ctx context.Context, client *http.Client, id, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return n.send(ctx, client, id, path, in, out)
}

// send is post with a time limit of the caller's own.
func (n *Node) send(ctx context.Context, client *http.Client, id, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+id+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return retryable{errors.Unwrap(err)} // without the address, which means nothing to a user
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	switch {
	case err != nil:
		return retryable{err}
	case res.StatusCode == http.StatusMisdirectedRequest:
		return retryable{errNoLeader}
	case res.StatusCode == http.StatusNotFound:
		return errUnknownPath
	case res.StatusCode != http.StatusOK:
		return errors.New(string(bytes.TrimSpace(body)))
	case out == nil:
		return nil
	}
	return json.Unmarshal(body, out)
}
