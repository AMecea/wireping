package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"wireping/internal/state"
)

const adminSocket = "admin.sock"

// Admin serves the command line until ctx ends. The socket is in the data
// directory, which only the node's own user and root can enter. Requests below
// /api/ go to people, who are accounts that the command line acts as.
func (n *Node) Admin(ctx context.Context, people http.Handler) error {
	path := filepath.Join(n.opt.Dir, adminSocket)
	os.Remove(path) // left over from a crash, the lock shows that nobody uses it
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	mux := http.NewServeMux()
	handle(mux, "POST /status", func(ctx context.Context, _ struct{}) (any, error) { return n.Status(ctx) })
	handle(mux, "POST /apply", func(ctx context.Context, file []byte) (any, error) { return nil, n.Apply(ctx, file) })
	handle(mux, "POST /apply/force", func(ctx context.Context, file []byte) (any, error) { return nil, n.apply(ctx, file, true) })
	handle(mux, "POST /config", func(context.Context, struct{}) (any, error) { return n.export() })
	handle(mux, "POST /user/add", func(ctx context.Context, r UserRequest) (any, error) { return nil, n.userAdd(ctx, r) })
	handle(mux, "POST /user/password", func(ctx context.Context, r UserRequest) (any, error) { return nil, n.userPassword(ctx, r) })
	handle(mux, "POST /user/grant", func(ctx context.Context, r UserRequest) (any, error) { return nil, n.userGrant(ctx, r) })
	handle(mux, "POST /user/revoke", func(ctx context.Context, r UserRequest) (any, error) { return nil, n.userRevoke(ctx, r) })
	handle(mux, "POST /user/disable", func(ctx context.Context, r UserRequest) (any, error) {
		return nil, n.userAccess(ctx, r.Name, true, false)
	})
	handle(mux, "POST /user/enable", func(ctx context.Context, r UserRequest) (any, error) {
		return nil, n.userAccess(ctx, r.Name, false, false)
	})
	handle(mux, "POST /user/remove", func(ctx context.Context, r UserRequest) (any, error) {
		return nil, n.userAccess(ctx, r.Name, false, true)
	})
	handle(mux, "POST /user/list", func(context.Context, struct{}) (any, error) { return n.userList(), nil })
	handle(mux, "POST /token", func(ctx context.Context, _ struct{}) (any, error) { return n.Token(ctx) })
	handle(mux, "POST /remove", func(ctx context.Context, name string) (any, error) { return nil, n.Remove(ctx, name) })
	handle(mux, "POST /rotate", func(ctx context.Context, name string) (any, error) { return nil, n.RotateKey(ctx, name) })
	handle(mux, "POST /public", func(ctx context.Context, p Public) (any, error) { return nil, n.openUp(ctx, p) })
	mux.Handle("/api/", people)
	s := &http.Server{Handler: mux, ErrorLog: quiet, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Client connects to the node that runs on dir, whatever host a request names.
func Client(dir string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", filepath.Join(dir, adminSocket))
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			err = notRunning{dir, opErr.Err}
		}
		return c, err
	}}}
}

type notRunning struct {
	dir string
	err error
}

func (e notRunning) Error() string {
	return fmt.Sprintf("WirePing is not running on %s (%v)", e.dir, e.err)
}
func (e notRunning) Unwrap() error { return e.err }

// Plain removes the address that Go adds to an error, which means nothing for a socket.
func Plain(err error) error {
	var e notRunning
	if errors.As(err, &e) {
		return e
	}
	return err
}

// Call sends a request to the node that runs on dir.
func Call(dir, path string, in, out any) error {
	client := Client(dir, 35*time.Second)
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	res, err := client.Post("http://node"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return Plain(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return errors.New(string(bytes.TrimSpace(body)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

// openUp turns a single node into the first node of a cluster. Its data stays.
func (n *Node) openUp(ctx context.Context, p Public) error {
	if n.id.Network != NetworkSingle {
		return errors.New("this node is already part of a cluster")
	}
	self, ok := n.members()[n.id.ID]
	if !ok {
		return errNoLeader
	}
	id := n.id
	id.Network = NetworkWireGuard
	if err := p.apply(&id, &self); err != nil {
		return err
	}
	if _, err := n.Do(ctx, &state.Command{Op: state.OpNetwork, Network: NetworkWireGuard}); err != nil {
		return err
	}
	if _, err := n.Do(ctx, &state.Command{Op: state.OpNode, Node: &self}); err != nil {
		return err
	}
	if err := writeJSON(n.opt.Dir, identityFile, id); err != nil {
		return err
	}
	signal(n.restart)
	return nil
}

// ReadIdentity returns who dir belongs to.
func ReadIdentity(dir string) (id Identity, err error) {
	err = readJSON(dir, identityFile, &id)
	return id, err
}
