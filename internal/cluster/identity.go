// Package cluster makes a group of nodes act as one: they agree on the
// configuration, elect a leader and replace it when it fails.
package cluster

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"wireping/internal/mesh"
	"wireping/internal/pki"
	"wireping/internal/state"
)

const (
	NetworkSingle    = "single"
	NetworkWireGuard = "wireguard"
)

// Identity is what a node needs to be recognized by the others. It stays on
// the node, in a file only it can read.
type Identity struct {
	ID, Name   string
	Network    string
	Cert, Key  []byte // PEM
	CA         []byte // PEM
	ClusterKey []byte // encrypts the log on disk
	Listen     string // address for joining nodes, empty if not public
}

// genesis starts a new cluster. It is deleted once its content is in the log.
type genesis struct {
	CAKey []byte
	Node  state.Node
}

const (
	identityFile = "identity.json"
	genesisFile  = "genesis.json"
	membersFile  = "members.json"
	addressFile  = "addresses.json" // where nodes were last reached, by ID
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

func checkName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("invalid node name %q: use up to 31 lowercase letters, digits and dashes", name)
	}
	return nil
}

func writeJSON(dir, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, name+".new")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

func readJSON(dir, name string, v any) error {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", name, err)
	}
	return nil
}

// Exists reports whether dir already belongs to a node.
func Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, identityFile))
	return err == nil
}

// Public describes how others reach a node. The zero value means they cannot.
type Public struct {
	Host   string // host, or host:port if WireGuard uses another port
	Listen string // where to accept joining nodes, such as :443
}

func (p Public) apply(id *Identity, n *state.Node) error {
	if p.Host == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(p.Host)
	if err != nil {
		host, port = p.Host, fmt.Sprint(mesh.DefaultUDPPort)
	}
	n.Endpoint = net.JoinHostPort(host, port)
	if p.Listen != "" {
		_, port, err := net.SplitHostPort(p.Listen)
		if err != nil {
			return fmt.Errorf("invalid listen address: %w", err)
		}
		id.Listen, n.Gateway = p.Listen, net.JoinHostPort(host, port)
	}
	return checkEndpoint(n.Endpoint)
}

func checkEndpoint(s string) error {
	if host, port, err := net.SplitHostPort(s); s != "" && (err != nil || host == "" || port == "") {
		return fmt.Errorf("invalid address %q", s)
	}
	return nil
}

// Init creates the first node of a new cluster.
func Init(dir, name, network string, public Public) error {
	if err := checkName(name); err != nil {
		return err
	}
	if Exists(dir) {
		return fmt.Errorf("%s already belongs to a node", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ca, caKey, err := pki.NewCA()
	if err != nil {
		return err
	}
	pub, key, err := pki.NewKey()
	if err != nil {
		return err
	}
	id := Identity{ID: "n1", Name: name, Network: network, Key: key, CA: ca, ClusterKey: make([]byte, 32)}
	rand.Read(id.ClusterKey)
	if id.Cert, err = pki.Issue(ca, caKey, id.ID, pub); err != nil {
		return err
	}
	now := time.Now().UTC()
	g := genesis{caKey, state.Node{ID: id.ID, Name: name, IP: state.TunnelIP(1), Pin: pki.Pin(pub), Joined: now, KeyAt: now}}
	if err := public.apply(&id, &g.Node); err != nil {
		return err
	}
	if err := writeJSON(dir, genesisFile, g); err != nil {
		return err
	}
	return writeJSON(dir, identityFile, id)
}

// members is a copy of the member list. After a restart the log is only
// replayed with the help of other nodes, so finding them needs this file.
type members struct {
	Index uint64
	Nodes map[string]state.Node
}
