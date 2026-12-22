package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"wireping/internal/config"
)

const maxReply = 16 << 10

// exchange sends the payload of a tcp or udp check, if there is one, and waits
// for the expected reply. Errors do not show what was received: a server can
// repeat the payload, which may hold secrets.
func (p *Prober) exchange(ctx context.Context, conn net.Conn, r *Result) error {
	defer endWith(ctx, conn)()
	start := time.Now()
	defer func() { r.Timing.Wait = time.Since(start) }()
	if len(p.check.Payload) > 0 {
		if _, err := conn.Write(p.check.Payload); err != nil {
			return err
		}
	}
	e := &p.check.Expect
	buf, n := make([]byte, maxReply), 0
	for {
		m, err := conn.Read(buf[n:])
		n += m
		switch {
		case bytes.Contains(buf[:n], e.Reply):
			return nil
		case err == nil && p.check.Type == config.TypeTCP && n < len(buf):
			continue // the rest may still arrive, but a datagram is complete
		case n == 0 && errors.Is(err, io.EOF):
			return errors.New("connection was closed without a reply")
		case n == 0 && err != nil:
			return err
		}
		want := fmt.Sprintf("%q", e.Reply)
		if e.ReplyContainsHex != "" {
			want = fmt.Sprintf("hex %x", e.Reply)
		}
		return fmt.Errorf("reply of %d bytes does not contain %s", n, want)
	}
}

// endWith makes reads and writes on conn fail once ctx ends. The returned
// function gives conn free again.
func endWith(ctx context.Context, conn interface{ SetDeadline(time.Time) error }) func() bool {
	return context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
}
