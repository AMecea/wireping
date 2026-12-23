package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	crand "crypto/rand"

	"github.com/hashicorp/raft"

	"wireping/internal/config"
	"wireping/internal/monitor"
	"wireping/internal/notify"
	"wireping/internal/state"
)

const changeTimeout = 10 * time.Second

var errNewLeader = errors.New("a new leader is still waiting for the other nodes")

// report is what every node regularly sends to the leader.
type report struct {
	Seq     int64          // of the votes
	Full    bool           // Votes is filled in
	Votes   []monitor.Vote `json:",omitempty"`
	Applied uint64
	Version string
	Format  int `json:",omitempty"` // see config.Format, 0 in versions that do not report it
}

type reportReply struct{ Need bool } // the leader does not have these votes yet

type received struct {
	report
	at time.Time
}

// leaderState is what a leader knows about the nodes. A new leader starts
// empty, and reports is nil while this node does not lead.
type leaderState struct {
	mu      sync.Mutex
	since   time.Time
	reports map[string]received
}

func (l *leaderState) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.since, l.reports = time.Now(), map[string]received{}
}

func (l *leaderState) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reports = nil
}

func (l *leaderState) receive(id string, r report) reportReply {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reports == nil {
		return reportReply{true}
	}
	old, known := l.reports[id]
	if !r.Full {
		if !known || old.Seq != r.Seq {
			return reportReply{true}
		}
		r.Votes = old.Votes
	}
	l.reports[id] = received{r, time.Now()}
	return reportReply{}
}

// report keeps the leader informed about this node and its votes.
func (n *Node) report(ctx context.Context) {
	tick := time.NewTicker(n.opt.Timing.Heartbeat)
	defer tick.Stop()
	n.seq = time.Now().UnixNano()
	full := true
	for {
		_, id := n.raft.LeaderWithID()
		if id != "" {
			r := report{Seq: n.seq, Applied: n.raft.AppliedIndex(), Version: n.opt.Version, Format: config.Format, Full: full}
			if n.opt.like == "old" {
				r.Format = 1
			}
			if full {
				r.Votes = n.sched.Votes()
			}
			var reply reportReply
			var err error
			if string(id) == n.id.ID {
				reply = n.leader.receive(n.id.ID, r)
			} else {
				rctx, cancel := context.WithTimeout(ctx, max(n.opt.Timing.Heartbeat, time.Second)) // soon enough to notice a new leader
				err = n.post(rctx, n.api, string(id), "/report", r, &reply)
				cancel()
			}
			if err == nil && reply.Need && !full {
				full = true
				continue
			}
			full = err != nil
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-n.sched.Changed():
			n.seq = time.Now().UnixNano()
			full = true
		}
	}
}

func (n *Node) watchLeadership(ctx context.Context) {
	stop, done := func() {}, make(chan struct{})
	close(done)
	for {
		select {
		case <-ctx.Done():
			stop()
			<-done
			return
		case leads := <-n.raft.LeaderCh():
			stop()
			<-done
			if leads {
				lctx, cancel := context.WithCancel(ctx)
				stop, done = cancel, make(chan struct{})
				go func() { n.lead(lctx); n.leader.clear(); close(done) }()
			}
		}
	}
}

// lead does the work only one node may do.
func (n *Node) lead(ctx context.Context) {
	if err := n.raft.Barrier(n.opt.Timing.Election * 3).Error(); err != nil { // know everything the last leader did
		slog.Warn("leadership ended early", "error", err)
		return
	}
	slog.Info("this node is now the leader")
	defer slog.Info("this node is no longer the leader")
	if err := n.create(ctx); err != nil {
		slog.Error("cannot create the cluster", "error", err)
		return
	}
	n.leader.reset()
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { n.sender.Run(ctx) })
	every := func(d time.Duration, f func(context.Context)) {
		wg.Go(func() {
			for tick := time.Tick(d); ; {
				select {
				case <-ctx.Done():
					return
				case <-tick:
					f(ctx)
				}
			}
		})
	}
	every(n.opt.Timing.Judge, n.judge)
	every(n.opt.Timing.Heartbeat, n.arrange)
	every(time.Hour, func(ctx context.Context) { n.commit(ctx, &state.Command{Op: state.OpPrune}) })
}

// create puts the content of genesis.json into the log of a new cluster.
func (n *Node) create(ctx context.Context) error {
	var g genesis
	if err := readJSON(n.opt.Dir, genesisFile, &g); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if n.opt.Network != nil {
		keys, err := n.opt.Network.Keys()
		if err != nil {
			return err
		}
		g.Node.Key = keys.Active
	}
	g.Node.Version = n.opt.Version
	if _, err := n.commit(ctx, &state.Command{Op: state.OpInit, CACert: n.id.CA, CAKey: g.CAKey, Network: n.id.Network, Node: &g.Node}); err != nil {
		return err
	}
	return os.Remove(filepath.Join(n.opt.Dir, genesisFile))
}

// live returns what the nodes with a vote last reported. It returns false while
// a new leader has not heard from everybody and should wait.
func (n *Node) live(now time.Time) (map[string]received, bool) {
	all := n.members()
	n.leader.mu.Lock()
	defer n.leader.mu.Unlock()
	out := map[string]received{}
	for id := range all {
		if r, ok := n.leader.reports[id]; ok && now.Sub(r.at) < n.opt.Timing.Live {
			out[id] = r
		}
	}
	return out, n.leader.reports != nil && (len(out) == len(all) || now.Sub(n.leader.since) > n.opt.Timing.Live)
}

// judge opens and resolves incidents.
func (n *Node) judge(ctx context.Context) {
	now := time.Now()
	cfg := n.config()
	live, ready := n.live(now)
	if cfg == nil || !ready {
		return
	}
	all := n.members()
	var reports []monitor.Report
	for _, m := range state.SortNodes(all) {
		if r, ok := live[m.ID]; ok {
			reports = append(reports, monitor.Report{Node: m.Name, Votes: r.Votes})
		}
	}
	var changes []*state.Command
	n.fsm.view(func(s *state.State) {
		changes = monitor.Judge(now, n.id.Name, cfg, s, reports)
		changes = append(changes, n.offline(now, cfg, s)...)
	})
	for _, c := range changes {
		log := slog.With("org", c.Incident.Org, "check", c.Incident.Check, "kind", c.Incident.Kind, "incident", c.Incident.ID)
		if _, err := n.commit(ctx, c); err != nil {
			log.Error("cannot save incident, will try again", "error", err)
			return
		}
		if c.Op == state.OpResolve {
			log.Info("incident resolved")
		} else {
			log.Warn("incident opened", "reason", c.Incident.Reason)
		}
	}
	if len(changes) > 0 {
		n.sender.Wake()
	}
}

const kindOffline = "offline"

// offline raises and ends the alerts about nodes that stopped reporting.
func (n *Node) offline(now time.Time, cfg *config.Config, s *state.State) (out []*state.Command) {
	n.leader.mu.Lock()
	defer n.leader.mu.Unlock()
	silent := map[string]time.Duration{}
	for id, m := range s.Nodes {
		last := n.leader.since
		if m.Joined.After(last) {
			last = m.Joined
		}
		if r, ok := n.leader.reports[id]; ok {
			last = r.at
		}
		if now.Sub(last) > n.opt.Timing.Offline {
			silent[id] = now.Sub(last)
		}
	}
	for id, d := range silent {
		if _, open := s.OpenIncident(config.PlatformOrg, id, kindOffline); open {
			continue
		}
		i := &state.Incident{ID: strings.ToLower(crand.Text()), Org: config.PlatformOrg, Check: id, Kind: kindOffline,
			Opened: now.Add(-d).UTC(), Reason: "no contact"}
		out = append(out, &state.Command{Op: state.OpIncident, Incident: i, Notes: n.notes(cfg, i.ID+"/opened", i.ID, notify.Message{
			Severity: "error", Title: "Node " + s.Nodes[id].Name + " is offline",
			Fields: []notify.Field{{Name: "Last contact", Value: i.Opened.Format("2 January 2006 15:04:05 UTC")}}})})
	}
	for _, i := range s.Incidents {
		m, member := s.Nodes[i.Check]
		if !i.Open() || i.Kind != kindOffline || member && silent[i.Check] > 0 {
			continue
		}
		title := "Node " + m.Name + " is back"
		if !member {
			title = "Node " + i.Check + " was removed"
		} else if _, heard := n.leader.reports[i.Check]; !heard {
			continue // a new leader has to wait before it can tell
		}
		out = append(out, &state.Command{Op: state.OpResolve, Incident: &i,
			Payload: n.message(i.ID, notify.Message{Resolved: true, Title: title})})
	}
	return out
}

func (n *Node) message(incident string, m notify.Message) []byte {
	m.IncidentID, m.Node, m.At = incident, n.id.Name, time.Now().UTC()
	b, _ := json.Marshal(m)
	return b
}

// notes addresses a message to all platform destinations.
func (n *Node) notes(cfg *config.Config, key, incident string, m notify.Message) (out []state.Note) {
	if cfg == nil {
		return nil
	}
	id := incident
	if id == "" {
		id = key
	}
	b := n.message(id, m)
	for _, d := range cfg.Org(config.PlatformOrg).AlertsFor(&config.Check{}) {
		if d.Type == config.DestPagerDuty && m.Severity == "warning" {
			continue
		}
		out = append(out, state.Note{Key: key + "/" + d.Name, Org: config.PlatformOrg, Incident: incident, Destination: d.Name, Payload: b})
	}
	return out
}

// warning is a security event one node noticed.
type warning struct{ Kind, Detail string }

func (n *Node) warn(w warning) {
	ctx, cancel := context.WithTimeout(context.Background(), changeTimeout)
	defer cancel()
	var err error
	if n.raft.State() == raft.Leader {
		err = n.record(ctx, n.id.ID, w)
	} else if _, id := n.raft.LeaderWithID(); id != "" {
		err = n.post(ctx, n.api, string(id), "/warn", w, nil)
	} else {
		err = errNoLeader
	}
	if err != nil {
		slog.Error("cannot pass on a warning", "error", err)
	}
}

// record queues the alert for a warning, at most once an hour per node and kind.
func (n *Node) record(ctx context.Context, from string, w warning) error {
	title, ok := suspicion[w.Kind]
	if !ok {
		return errors.New("unknown warning")
	}
	key := fmt.Sprintf("warning/%s/%s/%s", w.Kind, from, time.Now().UTC().Format("2006-01-02T15"))
	_, err := n.commit(ctx, &state.Command{Op: state.OpNotes, Notes: n.notes(n.config(), key, "", notify.Message{Severity: "error", Title: title,
		Fields: []notify.Field{{Name: "Noticed by", Value: n.members()[from].Name}, {Name: "Latest", Value: w.Detail[:min(len(w.Detail), 300)]}}})})
	n.sender.Wake()
	return err
}

// prepare checks a change before the leader saves it. Messages about nodes are
// written here, so that no other node can leave them out.
func (n *Node) prepare(ctx context.Context, c *state.Command) error {
	c.Audit = nil // nobody else writes these
	if c.Op.Needs() > 0 {
		return n.prepareAccounts(ctx, c)
	}
	all := n.members()
	var title string
	severity := "warning"
	log := func(what string) {
		n.fsm.view(func(s *state.State) {
			c.Audit = []state.Entry{{Who: n.asker(ctx, c, s), Org: config.PlatformOrg, What: what}}
		})
	}
	switch c.Op {
	case state.OpConfig:
		var current []byte
		n.fsm.view(func(s *state.State) { current = s.Config })
		return n.describe(ctx, c, current)
	case state.OpToken:
		log("created a token for a new node")
	case state.OpJoin:
		title = "Node " + c.Node.Name + " joined the cluster"
		c.Audit = []state.Entry{{Who: "node " + c.Node.Name, Org: config.PlatformOrg, What: "joined the cluster"}}
	case state.OpNode:
		old, ok := all[c.Node.ID]
		if ok && old.Key != "" && old.Key != c.Node.Key {
			if err := n.everyoneOnline("the key of " + old.Name + " cannot change"); err != nil {
				return err
			}
			title = "Node " + old.Name + " changed its network key"
		}
	case state.OpRotate:
		log("asked node " + all[c.Node.ID].Name + " to change its key")
		return n.everyoneOnline("a key cannot change")
	case state.OpRemove:
		m, ok := all[c.Node.ID]
		if !ok {
			return errors.New("no such node")
		}
		if err := n.canRemove(all, m); err != nil {
			return err
		}
		title = "Node " + m.Name + " was removed from the cluster"
		log("removed node " + m.Name)
	}
	c.Notes = append([]state.Note(nil), c.Notes...)
	if title != "" {
		c.Notes = n.notes(n.config(), "node/"+crand.Text(), "", notify.Message{Severity: severity, Title: title})
	}
	return nil
}

// everyoneReads protects nodes of an older version. They would refuse the
// configuration, and a leader among them would stop alerting. Nodes that are
// offline must not block a change, so they are not asked.
func (n *Node) everyoneReads(cfg *config.Config) error {
	if cfg.Needs() == 0 {
		return nil
	}
	live, ready := n.live(time.Now())
	if !ready {
		return retryable{errNewLeader}
	}
	for _, m := range state.SortNodes(n.members()) {
		if r, ok := live[m.ID]; ok && r.Format < cfg.Needs() {
			return fmt.Errorf("node %s runs version %s, which does not know everything in this configuration yet: update it first", m.Name, r.Version)
		}
	}
	return nil
}

// everyoneOnline protects nodes that are offline: they would come back with the
// old key of a changed node and might not find anybody.
func (n *Node) everyoneOnline(what string) error {
	live, ready := n.live(time.Now())
	if !ready {
		return retryable{errNewLeader}
	}
	for id, m := range n.members() {
		if _, ok := live[id]; !ok {
			return fmt.Errorf("%s while node %s is offline", what, m.Name)
		}
	}
	return nil
}
