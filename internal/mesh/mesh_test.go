package mesh

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var ips = []netip.Addr{netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")}

type node struct {
	Client
	dir  string
	ip   netip.Addr
	port int
	stop func()
}

func freePort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func startNode(t *testing.T, ip netip.Addr) *node {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("the network process refuses to run as root")
	}
	dir, err := os.MkdirTemp("", "mesh") // unix socket paths must be short
	if err != nil {
		t.Fatal(err)
	}
	n := &node{Client{filepath.Join(dir, "s")}, dir, ip, freePort(t), nil}
	n.run(t)
	t.Cleanup(func() { n.stop(); os.RemoveAll(dir) })
	return n
}

func (n *node) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, n.dir, n.Socket, n.port, func() error { return nil }) }()
	n.stop = func() { cancel(); <-done }
	eventually(t, "network process answers", func() bool { _, err := n.Keys(); return err == nil })
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("did not happen: %s", what)
}

func (n *node) key(t *testing.T) string {
	t.Helper()
	k, err := n.Keys()
	if err != nil {
		t.Fatal(err)
	}
	return k.Active
}

func (n *node) peer(t *testing.T) Peer {
	return Peer{Key: n.key(t), IP: n.ip, Endpoint: fmt.Sprintf("127.0.0.1:%d", n.port)}
}

func (n *node) configure(t *testing.T, peers ...Peer) {
	t.Helper()
	if err := n.Configure(Config{Address: n.ip, Key: n.key(t), Peers: peers}); err != nil {
		t.Fatal(err)
	}
}

// echo answers every stream and says who it thinks is calling.
func (n *node) echo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for ctx.Err() == nil {
			c, from, err := n.Accept(ctx)
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			go func() {
				defer c.Close()
				fmt.Fprintf(c, "hello %s\n", from)
				io.Copy(c, c)
			}()
		}
	}()
}

func greet(n *node, to netip.Addr) (net.Conn, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	c, err := n.Dial(ctx, to)
	if err != nil {
		return nil, ""
	}
	return c, readLine(c)
}

func readLine(c net.Conn) string {
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	var s strings.Builder
	for b := make([]byte, 1); ; {
		if _, err := c.Read(b); err != nil || b[0] == '\n' {
			return s.String()
		}
		s.Write(b)
	}
}

func pair(t *testing.T) (a, b *node) {
	a, b = startNode(t, ips[0]), startNode(t, ips[1])
	a.configure(t, b.peer(t))
	b.configure(t, a.peer(t))
	a.echo(t)
	b.echo(t)
	return a, b
}

func TestStreams(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	c, hello := greet(a, b.ip)
	if hello != "hello 10.77.0.1" {
		t.Fatalf("got %q", hello)
	}
	defer c.Close()
	big := make([]byte, 300_000)
	rand.Read(big)
	go func() { c.Write(big); c.(*net.UnixConn).CloseWrite() }()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if back, err := io.ReadAll(c); err != nil || string(back) != string(big) {
		t.Errorf("stream was damaged: %d of %d bytes, %v", len(back), len(big), err)
	}
	if _, err := a.Dial(context.Background(), ips[2]); err == nil {
		t.Error("dialed an address that is not a member")
	}
	s, err := b.Status()
	if err != nil || s.Peers[a.ip].Endpoint != fmt.Sprintf("127.0.0.1:%d", a.port) || time.Since(s.Peers[a.ip].Handshake) > time.Minute {
		t.Errorf("status %+v %v", s, err)
	}

	// The network process restarts alone: the main process only has to configure it again.
	b.stop()
	b.run(t)
	if s, err := b.Status(); err != nil || s.Configured {
		t.Fatalf("after a restart: %+v %v", s, err)
	}
	b.configure(t, a.peer(t))
	eventually(t, "connection after a restart", func() bool { _, h := greet(a, b.ip); return h != "" })
}

// intruder is somebody who stole a member's WireGuard key and runs their own software.
func intruder(t *testing.T, private string, as netip.Addr, victim *node) *netstack.Net {
	t.Helper()
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{as}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	bind, err := newUDPBind(0)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", private, victim.key(t), victim.port)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return stack
}

func try(s *netstack.Net, to string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := s.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(to))
	if err == nil {
		c.Close()
	}
	return err
}

func TestStolenKeyReachesOnlyOnePort(t *testing.T) {
	t.Parallel()
	victim, other := startNode(t, ips[0]), startNode(t, ips[2])
	stolen, _ := newKey()
	victim.configure(t, Peer{Key: public(stolen), IP: ips[1]}, other.peer(t))
	other.configure(t, victim.peer(t))
	other.echo(t)
	eventually(t, "victim reaches the third node", func() bool { _, h := greet(victim, other.ip); return h != "" })

	host := httptest.NewServer(http.NotFoundHandler()) // some service on the victim's host
	defer host.Close()
	_, hostPort, _ := net.SplitHostPort(host.Listener.Addr().String())

	thief := intruder(t, stolen, ips[1], victim)
	if err := try(thief, "10.77.0.1:7443", 10*time.Second); err != nil {
		t.Fatalf("the test itself does not work: %v", err)
	}
	// Refusals come back at once, so a short timeout is enough.
	type result struct {
		port string
		open bool
	}
	var ports []string
	for p := 1; p <= 1024; p++ {
		ports = append(ports, fmt.Sprint(p))
	}
	ports = append(ports, "7443", "8080", "9000", fmt.Sprint(victim.port), hostPort)
	jobs, results := make(chan string), make(chan result)
	for range 32 {
		go func() {
			for p := range jobs {
				results <- result{p, try(thief, "10.77.0.1:"+p, 2*time.Second) == nil}
			}
		}()
	}
	go func() {
		for _, p := range ports {
			jobs <- p
		}
		close(jobs)
	}()
	for range ports {
		if r := <-results; r.open != (r.port == "7443") {
			t.Errorf("port %s open: %v", r.port, r.open)
		}
	}
	for what, to := range map[string]string{
		"the host":             "127.0.0.1:" + hostPort,
		"a third node":         "10.77.0.3:7443",
		"the metadata service": "169.254.169.254:80",
		"the internet":         "1.1.1.1:443",
	} {
		if try(thief, to, time.Second) == nil {
			t.Errorf("reached %s through a node", what)
		}
	}
}

func TestAddressesCannotBeBorrowed(t *testing.T) {
	t.Parallel()
	victim := startNode(t, ips[0])
	stolen, _ := newKey()
	honest, _ := newKey()
	victim.configure(t, Peer{Key: public(stolen), IP: ips[1]}, Peer{Key: public(honest), IP: ips[2]})
	if err := try(intruder(t, stolen, ips[1], victim), "10.77.0.1:7443", 10*time.Second); err != nil {
		t.Fatalf("the test itself does not work: %v", err)
	}
	if try(intruder(t, stolen, ips[2], victim), "10.77.0.1:7443", 3*time.Second) == nil {
		t.Error("a node used the address of another one")
	}
	unknown, _ := newKey()
	if try(intruder(t, unknown, ips[1], victim), "10.77.0.1:7443", 3*time.Second) == nil {
		t.Error("an unknown key was accepted")
	}
}

func TestRemovedPeerIsCutOff(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	c, hello := greet(b, a.ip)
	if hello == "" {
		t.Fatal("no connection")
	}
	a.configure(t)
	fmt.Fprintln(c, "still there?")
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 10)); err == nil {
		t.Errorf("a removed node still got %d bytes over an open stream", n)
	}
	if _, hello := greet(b, a.ip); hello != "" {
		t.Error("a removed node connected again")
	}
}

func TestKeyChangeKeepsStreamsOpen(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	c, hello := greet(a, b.ip)
	if hello == "" {
		t.Fatal("no connection")
	}
	before := b.key(t)
	keys, err := b.NewKey()
	if err != nil || keys.Active != before || keys.Next == before || keys.Next == "" {
		t.Fatalf("%+v %v", keys, err)
	}
	if again, _ := b.NewKey(); again != keys {
		t.Error("a key that is waiting to be used was replaced")
	}
	p := b.peer(t)
	p.Key = keys.Next
	a.configure(t, p)
	if err := b.Configure(Config{Address: b.ip, Key: keys.Next, Peers: []Peer{a.peer(t)}}); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(c, "same stream")
	if got := readLine(c); got != "same stream" {
		t.Errorf("the stream broke: %q", got)
	}
	if after, _ := b.Keys(); after != (Keys{Active: keys.Next, Old: before}) {
		t.Errorf("after the change: %+v", after)
	}
	if err := b.DropKey(); err != nil {
		t.Error(err)
	}
	if after, _ := b.Keys(); after != (Keys{Active: keys.Next}) {
		t.Errorf("after forgetting the old key: %+v", after)
	}
	b.stop()
	b.run(t)
	if b.key(t) != keys.Next {
		t.Error("the new key was not saved")
	}
}

func TestBadTraffic(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	if _, hello := greet(a, b.ip); hello == "" {
		t.Fatal("no connection")
	}
	flood, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", b.port))
	if err != nil {
		t.Fatal(err)
	}
	defer flood.Close()
	answered := make(chan bool, 1)
	go func() {
		flood.SetReadDeadline(time.Now().Add(4 * time.Second))
		_, err := flood.Read(make([]byte, 100))
		answered <- err == nil
	}()
	end := time.Now().Add(2 * time.Second)
	buf := make([]byte, 1500)
	sent := 0
	for i := 0; time.Now().Before(end); i++ {
		size := []int{0, 1, 32, 64, 92, 148, 1500}[i%7] // includes the sizes of real messages
		rand.Read(buf[:size])
		if size > 4 && i%2 == 0 {
			copy(buf, []byte{byte(1 + i/2%4), 0, 0, 0}) // valid message type
		}
		if _, err := flood.Write(buf[:size]); err == nil {
			sent++
		}
	}
	if _, hello := greet(a, b.ip); hello == "" {
		t.Error("no connection after the flood")
	}
	if <-answered {
		t.Error("answered a stranger")
	}
	t.Logf("%d packets", sent)
}

func TestKeyStaysPrivate(t *testing.T) {
	t.Parallel()
	n := startNode(t, ips[0])
	n.configure(t)
	path := filepath.Join(n.dir, "wireguard.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v %v", info.Mode(), err)
	}
	raw, _ := os.ReadFile(path)
	secret := strings.Split(string(raw), `"`)[1]
	if len(secret) != 64 {
		t.Fatal("cannot find the key")
	}
	for _, op := range []string{"keys", "status", "newkey", "private_key", "configure"} {
		c, err := net.Dial("unix", n.Socket)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, `{"Op":%q,"Config":{"Key":"x"}}`+"\n", op)
		c.SetReadDeadline(time.Now().Add(time.Second))
		if b, _ := io.ReadAll(c); strings.Contains(string(b), secret) {
			t.Errorf("%s revealed the private key", op)
		}
		c.Close()
	}
}

// WireGuard follows a peer to where its packets come from. If that turns out to
// be a dead end, the configured address must work again.
func TestReturnsToTheConfiguredAddress(t *testing.T) {
	t.Parallel()
	a, b := pair(t)
	right := b.peer(t)
	if _, hello := greet(a, b.ip); hello == "" {
		t.Fatal("no connection")
	}
	b.stop()
	home := b.port
	b.port = freePort(t)
	b.run(t)
	b.configure(t, a.peer(t))
	eventually(t, "b is found at another port", func() bool { _, h := greet(b, a.ip); return h != "" })
	b.stop()
	b.port = home
	b.run(t)
	from := a.peer(t)
	from.Endpoint = "" // b waits for a
	b.configure(t, from)
	b.echo(t)
	right.Try++
	a.configure(t, right)
	// WireGuard itself waits 15 seconds before it gives up on the old connection.
	start := time.Now()
	for hello := ""; hello == ""; _, hello = greet(a, b.ip) {
		if time.Since(start) > 40*time.Second {
			t.Fatal("a does not use the configured address again")
		}
	}
}
