package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

// udpServer answers every datagram, or stays silent if answer returns nil.
func udpServer(t *testing.T, listen string, answer func([]byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if a := answer(buf[:n]); a != nil {
				conn.WriteTo(a, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

// tcpServer runs talk on every connection and closes it afterwards.
func tcpServer(t *testing.T, talk func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); talk(c) }()
		}
	}()
	return l.Addr().String()
}

func TestUDP(t *testing.T) {
	answer := func(b []byte) []byte {
		switch string(b) {
		case "\x00\xffping":
			return []byte("\xfe\x00pong")
		case "slow":
			time.Sleep(100 * time.Millisecond)
			return []byte("pong")
		case "empty":
			return []byte{}
		case "echo hidden":
			return b
		}
		return nil
	}
	addresses := []string{udpServer(t, "127.0.0.1:0", answer)}
	if conn, err := net.ListenPacket("udp", "[::1]:0"); err == nil { // not every container has IPv6
		conn.Close()
		addresses = append(addresses, udpServer(t, "[::1]:0", answer))
	}
	for _, address := range addresses {
		for _, tc := range []struct{ extra, want string }{
			{`send_hex: "00 ff 70 69 6e 67", expect: {reply_contains: pong}`, ""},
			{`send_hex: 00ff70696e67, expect: {reply_contains_hex: fe00}`, ""},
			{`send_hex: 00ff70696e67, expect: {reply_contains_hex: "fe 01"}`, "reply of 6 bytes does not contain hex fe01"},
			{`send_hex: 00ff70696e67, expect: {reply_contains: "ping"}`, `reply of 6 bytes does not contain "ping"`},
			{`send: empty, expect: {reply_contains: x}`, `reply of 0 bytes does not contain "x"`},
			{`send: "echo hidden", expect: {reply_contains: x}`, `reply of 11 bytes does not contain "x"`}, // and not what it was
			{`send: silence, timeout: 100ms, expect: {reply_contains: x}`, "no answer within 100ms"},
		} {
			r := run(check(t, "type: udp, address: '"+address+"', "+tc.extra), loopback)
			if r.Error != tc.want || (r.Failure == OK) != (tc.want == "") {
				t.Errorf("%s: got %q %q, want %q", tc.extra, r.Failure, r.Error, tc.want)
			}
		}
	}
	r := run(check(t, "type: udp, address: '"+addresses[0]+"', send: slow, expect: {reply_contains: pong, max_response_time: 50ms}"), loopback)
	if r.Failure != OK || !r.Slow || r.Timing.Wait < 100*time.Millisecond {
		t.Errorf("slow reply: %+v", r)
	}
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	r = run(check(t, "type: udp, address: '"+closed.LocalAddr().String()+"', send: x, expect: {reply_contains: x}"), loopback)
	if r.Failure != Down || r.Error != "connection refused" {
		t.Errorf("closed port: %q %q", r.Failure, r.Error)
	}
}

func TestTCPExchange(t *testing.T) {
	address := tcpServer(t, func(c net.Conn) {
		io.WriteString(c, "220 ready\r\n")
		buf := make([]byte, 100)
		n, _ := c.Read(buf)
		switch string(buf[:n]) {
		case "PING\r\n": // in two parts, and the connection stays open
			io.WriteString(c, "+PO")
			time.Sleep(20 * time.Millisecond)
			io.WriteString(c, "NG")
			c.Read(buf)
		case "echo hidden":
			c.Write(buf[:n])
		case "endless":
			for {
				if _, err := c.Write(make([]byte, 4096)); err != nil {
					return
				}
			}
		case "hang":
			c.Read(buf)
		}
	})
	for _, tc := range []struct{ extra, want string }{
		{"", ""},
		{`, expect: {reply_contains: "220 "}`, ""},
		{`, send: "PING\r\n", expect: {reply_contains: "+PONG"}`, ""},
		{`, send: bye, expect: {reply_contains: "+PONG"}`, `reply of 11 bytes does not contain "+PONG"`},
		{`, send: "echo hidden", expect: {reply_contains: "+PONG"}`, `reply of 22 bytes does not contain "+PONG"`},
		{`, send: endless, expect: {reply_contains: "+PONG"}`, `reply of 16384 bytes does not contain "+PONG"`},
		{`, send: hang, timeout: 100ms, expect: {reply_contains: "+PONG"}`, `reply of 11 bytes does not contain "+PONG"`},
	} {
		r := run(check(t, "type: tcp, address: '"+address+"'"+tc.extra), loopback)
		if r.Error != tc.want || (r.Failure == OK) != (tc.want == "") || r.Timing.Connect == 0 {
			t.Errorf("%s: got %q %q, want %q", tc.extra, r.Failure, r.Error, tc.want)
		}
	}
	silent := tcpServer(t, func(c net.Conn) { c.Read(make([]byte, 100)) })
	for extra, want := range map[string]string{
		"send: x, ":        "connection was closed without a reply",
		"timeout: 100ms, ": "no answer within 100ms",
	} {
		if r := run(check(t, "type: tcp, address: '"+silent+"', "+extra+"expect: {reply_contains: x}"), loopback); r.Failure != Down || r.Error != want {
			t.Errorf("%s: %q %q, want %q", extra, r.Failure, r.Error, want)
		}
	}
}

// A removed or changed check must not go on until its timeout.
func TestExchangeEndsWithItsContext(t *testing.T) {
	address := udpServer(t, "127.0.0.1:0", func([]byte) []byte { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	New(check(t, "type: udp, address: '"+address+"', send: x, expect: {reply_contains: x}"), loopback, asIs).Run(ctx)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestPing(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1", "localhost"} {
		r := run(check(t, "type: icmp, address: '"+address+"'"), loopback)
		if r.Failure == Unable {
			t.Skip(r.Error) // depends on the system, see TestPingNotPermitted
		}
		if r.Failure != OK || r.Timing.Wait == 0 || r.Timing.Total < r.Timing.Wait {
			t.Errorf("%s: %+v", address, r)
		}
	}
	// Many at once: on macOS each socket also gets the answers to the others.
	c := check(t, "type: icmp, address: 127.0.0.1, timeout: 5s")
	results := make(chan Result)
	for range 20 {
		go func() { results <- run(c, loopback) }()
	}
	for range 20 {
		if r := <-results; r.Failure != OK {
			t.Error(r.Error)
		}
	}
	r := run(check(t, "type: icmp, address: no-such-host.invalid"), nil)
	if r.Failure != Down || !strings.HasPrefix(r.Error, "cannot look up no-such-host.invalid") {
		t.Errorf("unknown host: %q %q", r.Failure, r.Error)
	}
}

func TestPingWithoutAnswer(t *testing.T) {
	// A network that is reserved for documentation, so nobody answers. Some
	// systems have no route to it, which also means down.
	r := run(check(t, "type: icmp, address: 192.0.2.1, timeout: 200ms"), prefixes("192.0.2.0/24"))
	if r.Failure == Unable {
		t.Skip(r.Error)
	}
	if r.Failure != Down || r.Timing.Total > 5*time.Second {
		t.Errorf("%+v", r)
	}
}

func TestPingNotPermitted(t *testing.T) {
	listen := openPing
	defer func() { openPing = listen }()
	openPing = func(string, string) (*icmp.PacketConn, error) {
		return nil, os.NewSyscallError("socket", syscall.EACCES)
	}
	r := run(check(t, "type: icmp, address: 127.0.0.1"), loopback)
	if r.Failure != Unable || !strings.HasPrefix(r.Error, "this machine cannot ping (socket: permission denied)") {
		t.Errorf("%q %q", r.Failure, r.Error)
	}
	if runtime.GOOS == "linux" && !strings.Contains(r.Error, "net.ipv4.ping_group_range") {
		t.Errorf("%q does not say what to do", r.Error)
	}
	openPing = func(string, string) (*icmp.PacketConn, error) { return nil, errors.New("not supported") }
	if r := run(check(t, "type: icmp, address: 10.0.0.1"), loopback); r.Failure != Down {
		t.Errorf("a blocked address is a mistake in the configuration, not a local problem: %q", r.Error)
	}
}
