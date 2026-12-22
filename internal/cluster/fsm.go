package cluster

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/hashicorp/raft"

	"wireping/internal/pki"
	"wireping/internal/state"
)

// fsm connects the replicated log to the state. Everything raft writes to disk
// passes through here, encrypted.
type fsm struct {
	key     []byte
	changed func()

	mu sync.RWMutex
	st *state.State
}

func (f *fsm) Apply(l *raft.Log) any {
	var c state.Command
	b, err := pki.Unseal(f.key, l.Data)
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		panic("cannot read the cluster log: " + err.Error()) // going on would make this node disagree with the others
	}
	f.mu.Lock()
	r := f.st.Apply(l.Index, &c)
	f.mu.Unlock()
	f.changed()
	return r
}

// view gives read access. What f returns must not refer to the state's maps.
func (f *fsm) view(read func(*state.State)) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	read(f.st)
}

type snapshot []byte

func (f *fsm) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.RLock()
	b, err := json.Marshal(f.st)
	f.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	b, err = pki.Seal(f.key, b)
	return snapshot(b), err
}

func (s snapshot) Persist(to raft.SnapshotSink) error {
	if _, err := to.Write(s); err != nil {
		to.Cancel()
		return err
	}
	return to.Close()
}

func (s snapshot) Release() {}

func (f *fsm) Restore(from io.ReadCloser) error {
	defer from.Close()
	b, err := io.ReadAll(from)
	if err != nil {
		return err
	}
	if b, err = pki.Unseal(f.key, b); err != nil {
		return err
	}
	st := state.New()
	if err := json.Unmarshal(b, st); err != nil {
		return err
	}
	f.mu.Lock()
	f.st = st
	f.mu.Unlock()
	f.changed()
	return nil
}
