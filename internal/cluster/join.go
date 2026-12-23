package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"wireping/internal/config"
	"wireping/internal/mesh"
	"wireping/internal/pki"
	"wireping/internal/state"
)

const (
	tokenLife       = time.Hour
	joinsPerAddress = 10 // per minute
	joinsTotal      = 60
)

type joinRequest struct {
	Secret    string
	Name      string
	PublicKey []byte // of the certificate to issue
	Key       string // WireGuard public key
	Endpoint  string
	Gateway   string
	Version   string
	Format    int
}

type joinReply struct {
	ID         string
	Cert, CA   []byte
	ClusterKey []byte
	Members    members
}

// Token creates a one-time token and the command to use it with.
func (n *Node) Token(ctx context.Context) (string, error) {
	if n.opt.Network == nil {
		return "", errors.New("this is a single node, turn it into a cluster first: wireping mode cluster")
	}
	token, hash, err := pki.NewToken(n.id.CA)
	if err != nil {
		return "", err
	}
	if _, err := n.Do(ctx, &state.Command{Op: state.OpToken, Token: hash, Until: time.Now().Add(tokenLife).UTC()}); err != nil {
		return "", err
	}
	// Only now is it certain that this node, if it has just started, knows the members.
	gateway := ""
	for _, m := range state.SortNodes(n.members()) {
		if m.Gateway != "" {
			gateway = m.Gateway
			break
		}
	}
	if gateway == "" {
		return "", errors.New("no node accepts new nodes, because none was set up with -public")
	}
	return "wireping join https://" + strings.TrimSuffix(gateway, ":443") + " " + token, nil
}

// gateway is the only part that strangers on the internet can reach. It does
// one thing: exchange a valid token for a certificate.
func (n *Node) gateway() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		if !n.allowJoin(r.RemoteAddr) {
			http.Error(w, "too many attempts, wait a minute", http.StatusTooManyRequests)
			return
		}
		var req joinRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		reply, err := n.admit(r.Context(), req)
		if err != nil {
			n.suspicious("join", fmt.Sprintf("from %s: %v", r.RemoteAddr, err))
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(reply)
	})
	return &http.Server{Handler: mux, ErrorLog: quiet, MaxHeaderBytes: 8 << 10,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{n.cert}}}
}

func (n *Node) allowJoin(addr string) bool {
	host, _, _ := net.SplitHostPort(addr)
	minute := time.Now().Format("15:04")
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.joins[minute] == 0 {
		clear(n.joins)
	}
	n.joins[minute]++
	n.joins[host]++
	return n.joins[host] <= joinsPerAddress && n.joins[minute] <= joinsTotal
}

func (n *Node) admit(ctx context.Context, r joinRequest) (*joinReply, error) {
	key, err := hex.DecodeString(r.Key)
	if err != nil || len(key) != 32 || len(r.PublicKey) != ed25519.PublicKeySize || len(r.Version) > 50 {
		return nil, errors.New("invalid request")
	}
	if err := errors.Join(checkName(r.Name), checkEndpoint(r.Endpoint), checkEndpoint(r.Gateway)); err != nil {
		return nil, err
	}
	pub := ed25519.PublicKey(r.PublicKey)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res, err := n.Do(ctx, &state.Command{Op: state.OpJoin, Token: pki.HashSecret(r.Secret), Node: &state.Node{
		Name: r.Name, Pin: pki.Pin(pub), Key: r.Key, Endpoint: r.Endpoint, Gateway: r.Gateway, Version: r.Version, Format: r.Format, Request: rand.Text()}})
	if err != nil {
		return nil, err
	}
	// Wait for the change to arrive here too, so that the reply is complete. A single
	// node that has just become a cluster also has to add its own key first: without
	// it, the new node could never connect, and so not hear of the key later.
	complete := func() bool {
		all := n.members()
		_, ok := all[res.Node.ID]
		return ok && all[n.id.ID].Key != ""
	}
	for !complete() {
		select {
		case <-ctx.Done():
			return nil, errors.New("timeout, remove the node and join again")
		case <-time.After(50 * time.Millisecond):
		}
	}
	out := &joinReply{ID: res.Node.ID, CA: n.id.CA, ClusterKey: n.id.ClusterKey}
	var caKey []byte
	n.fsm.view(func(s *state.State) { caKey, out.Members.Index = s.CAKey, s.NodesIndex })
	out.Members.Nodes = n.members()
	if out.Cert, err = pki.Issue(n.id.CA, caKey, out.ID, pub); err != nil {
		return nil, err
	}
	slog.Info("node joined", "node", r.Name, "id", out.ID)
	return out, nil
}

// Join makes dir a node of the cluster that the token is for.
func Join(ctx context.Context, dir, address, token, name, version string, network Network, public Public) error {
	return join(ctx, dir, address, token, name, version, config.Format, network, public)
}

func join(ctx context.Context, dir, address, token, name, version string, format int, network Network, public Public) error {
	if err := checkName(name); err != nil {
		return err
	}
	if Exists(dir) {
		return fmt.Errorf("%s already belongs to a node", dir)
	}
	tok, err := pki.ParseToken(token)
	if err != nil {
		return err
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("the address must start with https://")
	}
	keys, err := network.Keys()
	if err != nil {
		return err
	}
	pub, key, err := pki.NewKey()
	if err != nil {
		return err
	}
	id := Identity{Name: name, Network: NetworkWireGuard, Key: key}
	var self state.Node
	if err := public.apply(&id, &self); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(joinRequest{Secret: tok.Secret(), Name: name, PublicKey: pub, Key: keys.Active,
		Endpoint: self.Endpoint, Gateway: self.Gateway, Version: version, Format: format})
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: tok.VerifyServer, // the token says which cluster is the right one
	}}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "POST", u.Scheme+"://"+u.Host+"/join", bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the cluster refused: %s", bytes.TrimSpace(b))
	}
	var reply joinReply
	if err := json.Unmarshal(b, &reply); err != nil {
		return err
	}
	id.ID, id.Cert, id.CA, id.ClusterKey = reply.ID, reply.Cert, reply.CA, reply.ClusterKey
	if _, err := tls.X509KeyPair(id.Cert, id.Key); err != nil {
		return fmt.Errorf("received a wrong certificate: %w", err)
	}
	if err := writeJSON(dir, membersFile, reply.Members); err != nil {
		return err
	}
	return writeJSON(dir, identityFile, id)
}

var _ Network = mesh.Client{}
