package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Client is the main process's side of the unix socket.
type Client struct{ Socket string }

func (c Client) Keys() (Keys, error) { return c.keys("keys") }

// NewKey creates a replacement key, or returns the one that is still waiting.
// It is used once Configure names it.
func (c Client) NewKey() (Keys, error) { return c.keys("newkey") }

func (c Client) keys(op string) (Keys, error) {
	r, err := c.call(request{Op: op})
	if err != nil || r.Keys == nil {
		return Keys{}, errors.Join(err, errMissing(r.Keys == nil))
	}
	return *r.Keys, nil
}

// DropKey forgets the old key.
func (c Client) DropKey() error {
	_, err := c.call(request{Op: "dropkey"})
	return err
}

func (c Client) Configure(cfg Config) error {
	_, err := c.call(request{Op: "configure", Config: &cfg})
	return err
}

func (c Client) Status() (Status, error) {
	r, err := c.call(request{Op: "status"})
	if err != nil || r.Status == nil {
		return Status{}, errors.Join(err, errMissing(r.Status == nil))
	}
	return *r.Status, nil
}

func errMissing(missing bool) error {
	if missing {
		return errors.New("no answer from the network process")
	}
	return nil
}

func (c Client) call(req request) (reply, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, r, err := c.open(ctx, req)
	if err == nil {
		conn.Close()
	}
	return r, err
}

// Dial opens a stream to another node.
func (c Client) Dial(ctx context.Context, ip netip.Addr) (net.Conn, error) {
	conn, _, err := c.open(ctx, request{Op: "dial", IP: ip})
	return conn, err
}

// Accept waits for a stream from another node and returns its tunnel address,
// which WireGuard has verified.
func (c Client) Accept(ctx context.Context) (net.Conn, netip.Addr, error) {
	conn, r, err := c.open(ctx, request{Op: "accept"})
	return conn, r.From, err
}

func (c Client) open(ctx context.Context, req request) (_ net.Conn, r reply, err error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, r, fmt.Errorf("the network process is not running: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() {
			err = ctx.Err()
		}
		if err != nil {
			conn.Close()
		}
	}()
	b, err := json.Marshal(req)
	if err != nil {
		return nil, r, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil, r, err
	}
	// Byte by byte, because what follows the line belongs to the stream.
	var line []byte
	for one := make([]byte, 1); len(line) < maxRequest; {
		if _, err := conn.Read(one); err != nil {
			return nil, r, err
		}
		if one[0] == '\n' {
			break
		}
		line = append(line, one[0])
	}
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, r, err
	}
	if r.Error != "" {
		return nil, r, errors.New(r.Error)
	}
	return conn, r, nil
}
