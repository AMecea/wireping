package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"

	"wireping/internal/config"
)

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// check parses YAML so tests use the same defaults as real checks.
func check(t *testing.T, yaml string) *config.Check {
	t.Helper()
	c, err := config.Parse([]byte("organizations:\n  - id: a\n    checks:\n      - {name: x, " + yaml + "}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c.Organizations[0].Checks[0]
}

func run(c *config.Check, allow []netip.Prefix) Result {
	return New(c, allow, asIs).Run(context.Background())
}

func TestAllowedAddresses(t *testing.T) {
	private := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for addr, want := range map[string]struct{ byDefault, allowlisted bool }{
		"93.184.216.34":          {true, true},
		"2606:4700::1111":        {true, true},
		"10.77.0.2":              {false, true}, // tunnel
		"127.0.0.1":              {false, true},
		"192.168.1.1":            {false, true},
		"100.64.0.1":             {false, true},
		"0.0.0.0":                {false, true},
		"::1":                    {false, true},
		"::ffff:127.0.0.1":       {false, true},
		"fd12::1":                {false, true},
		"64:ff9b::a9fe:a9fe":     {false, true}, // metadata address through NAT64
		"2002:7f00:1::":          {false, true}, // loopback through 6to4
		"169.254.169.254":        {false, false},
		"::ffff:169.254.169.254": {false, false},
		"fd00:ec2::254":          {false, false},
		"fe80::1":                {false, false},
	} {
		a := netip.MustParseAddr(addr)
		if got := allowed(a, nil); got != want.byDefault {
			t.Errorf("%s allowed = %v by default", addr, got)
		}
		if got := allowed(a, private); got != want.allowlisted {
			t.Errorf("%s allowed = %v when everything is allowlisted", addr, got)
		}
	}
}

func TestBlockedTargets(t *testing.T) {
	var hits atomic.Int32
	private := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer private.Close()
	port := private.URL[strings.LastIndex(private.URL, ":"):]
	datagrams := udpServer(t, "127.0.0.1:0", func([]byte) []byte { hits.Add(1); return []byte("pong") })
	_, udpPort, _ := net.SplitHostPort(datagrams)
	listen := openPing
	openPing = func(network, address string) (*icmp.PacketConn, error) { hits.Add(1); return listen(network, address) }
	defer func() { openPing = listen }()
	const exchange = ", send: ping, expect: {reply_contains: pong}"
	for _, target := range []string{
		"url: '" + private.URL + "'",
		"url: 'http://localhost" + port + "'", // blocked after the lookup
		"url: 'http://[::ffff:127.0.0.1]" + port + "'",
		"type: tcp, address: 'localhost" + port + "'",
		"type: tcp, address: 'localhost" + port + "'" + exchange,
		"type: tls, address: 'localhost" + port + "'",
		"type: udp, address: 'localhost:" + udpPort + "'" + exchange,
		"type: udp, address: '[::ffff:127.0.0.1]:" + udpPort + "'" + exchange,
		"type: icmp, address: localhost",
		"type: icmp, address: 127.0.0.1",
		"type: icmp, address: '::1'",
		"type: icmp, address: '::ffff:127.0.0.1'",
		"url: 'http://169.254.169.254/latest/meta-data/'",
	} {
		if r := run(check(t, target), nil); r.Failure != Down || !strings.Contains(r.Error, "is not allowed") {
			t.Errorf("%s: %q %q", target, r.Failure, r.Error)
		}
	}
	// Metadata addresses stay blocked even if an organization may reach everything.
	everything := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, ip := range []string{"169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254"} {
		hostPort := net.JoinHostPort(ip, "80")
		for _, target := range []string{
			"url: 'http://" + hostPort + "/'",
			"type: tcp, address: '" + hostPort + "'",
			"type: tls, address: '" + hostPort + "'",
			"type: udp, address: '" + hostPort + "'" + exchange,
			"type: icmp, address: '" + ip + "'",
		} {
			if r := run(check(t, target), everything); r.Failure != Down || !strings.Contains(r.Error, "is not allowed") {
				t.Errorf("%s: %q %q", target, r.Failure, r.Error)
			}
		}
	}
	// 127.0.0.1 is allowed here, but the redirect leads to an address that is not.
	redirect := httptest.NewServer(http.RedirectHandler("http://127.0.0.2"+port, http.StatusFound))
	defer redirect.Close()
	only := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	if r := run(check(t, "url: '"+redirect.URL+"'"), only); r.Failure != Down || !strings.Contains(r.Error, "127.0.0.2 is not allowed") {
		t.Errorf("redirect: %q %q", r.Failure, r.Error)
	}
	if hits.Load() != 0 {
		t.Errorf("a blocked server received %d requests", hits.Load())
	}
}

var proxied atomic.Int32

// Go reads proxy settings once per process, so they must be set before any test runs.
func TestMain(m *testing.M) {
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxied.Add(1) }))
	os.Setenv("HTTP_PROXY", proxy.URL)
	os.Exit(m.Run())
}

func TestProxySettingsAreIgnored(t *testing.T) {
	r := run(check(t, "url: 'http://169.254.169.254/'"), loopback)
	if r.Failure != Down || proxied.Load() != 0 {
		t.Errorf("a proxy bypassed the address guard: %+v", r)
	}
}

func TestExpectations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/down":
			w.WriteHeader(503)
		case "/slow":
			time.Sleep(150 * time.Millisecond)
		case "/hang":
			<-r.Context().Done()
		case "/big":
			w.Write(make([]byte, 3<<20))
		case "/short":
			w.Header().Set("Content-Length", "100")
		}
		w.Write([]byte(`{"state":"healthy","db":{"nodes":[{"up":true,"n":1}]}}`))
	}))
	defer srv.Close()
	for _, tc := range []struct{ path, extra, want string }{
		{"/", "", ""},
		{"/", "expect: {status: [2xx], headers: {content-type: application/JSON}, body_contains: healthy, body_matches: 'health[yi]', json: {db.nodes.0.up: true, db.nodes.0.n: 1, state: healthy}}", ""},
		{"/down", "", "status 503, expected 200-399"},
		{"/down", "expect: {status: [503]}", ""},
		{"/", "expect: {status: [204, 3xx]}", "status 200, expected 204, 300-399"},
		{"/", "expect: {headers: {X-Version: '2'}}", `header X-Version is "", expected "2"`},
		{"/", "expect: {body_contains: broken}", `response does not contain "broken"`},
		{"/", "expect: {body_matches: '^x'}", `response does not match "^x"`},
		{"/", "expect: {json: {state: down}}", `JSON state is "healthy", expected "down"`},
		{"/", "expect: {json: {db.nodes.0.n: '1'}}", `JSON db.nodes.0.n is 1, expected "1"`},
		{"/", "expect: {json: {db.nodes.5.n: 1}}", "JSON has no value at db.nodes.5.n"},
		{"/big", "", ""},
		{"/big", "expect: {json: {a: 1}}", "response is larger than 1 MB, so its JSON cannot be read"},
		{"/short", "", "response was cut off: unexpected EOF"},
		{"/hang", "timeout: 100ms", "no answer within 100ms"},
	} {
		c := check(t, "url: '"+srv.URL+tc.path+"', "+tc.extra)
		r := run(c, loopback)
		if r.Error != tc.want || (r.Failure == OK) != (tc.want == "") {
			t.Errorf("%s %s: got %q %q, want %q", tc.path, tc.extra, r.Failure, r.Error, tc.want)
		}
	}
	r := run(check(t, "url: '"+srv.URL+"/slow', expect: {max_response_time: 50ms}"), loopback)
	if r.Failure != OK || !r.Slow || r.Timing.Wait < 100*time.Millisecond || r.Timing.Total < r.Timing.Wait {
		t.Errorf("slow response: %+v", r)
	}
}

func TestRequestIsSentAsConfigured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 100)
		n, _ := r.Body.Read(b)
		user, pass, _ := r.BasicAuth()
		if r.Method != "PUT" || r.Host != "virtual.example" || r.Header.Get("X-Key") != "k" || string(b[:n]) != "ping" || user != "u" || pass != "p" {
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	c := check(t, "url: '"+srv.URL+"', request: {method: put, headers: {Host: virtual.example, X-Key: k}, body: ping, basic_auth: {username: u, password: p}}")
	if r := run(c, loopback); r.Failure != OK {
		t.Error(r.Error)
	}
}

func TestRedirectsKeepSecretsAtHome(t *testing.T) {
	var got http.Header
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header; hits++ }))
	defer other.Close()
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := http.StatusFound
		if r.Method == "POST" {
			code = http.StatusTemporaryRedirect // repeats the body
		}
		http.Redirect(w, r, other.URL, code)
	}))
	defer home.Close()
	const secrets = "headers: {X-Api-Key: hidden}, bearer_token: hidden"
	if r := run(check(t, "url: '"+home.URL+"', request: {"+secrets+"}"), loopback); r.Failure != OK || hits != 1 {
		t.Fatalf("redirect not followed: %+v", r)
	}
	for k, v := range got {
		if strings.Contains(strings.Join(v, ""), "hidden") {
			t.Errorf("header %s was sent to another site", k)
		}
	}
	r := run(check(t, "url: '"+home.URL+"', request: {method: post, body: hidden}"), loopback)
	if hits != 1 || !strings.Contains(r.Error, "not sent to another site") {
		t.Errorf("body was sent to another site: %q", r.Error)
	}
	r = run(check(t, "url: '"+home.URL+"', request: {follow_redirects: false}, expect: {status: [302]}"), loopback)
	if r.Failure != OK || hits != 1 {
		t.Errorf("follow_redirects: false was ignored: %+v", r)
	}
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issue(t *testing.T, parent *authority, tpl x509.Certificate) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tpl.NotBefore.IsZero() {
		tpl.NotBefore = time.Now().Add(-100 * 24 * time.Hour)
	}
	signer, signKey := &tpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &authority{cert, key}
}

// serve runs a TLS server and returns its port and how many requests got through.
func serve(t *testing.T, chain ...*authority) (string, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	pair := tls.Certificate{PrivateKey: chain[0].key}
	for _, a := range chain {
		pair.Certificate = append(pair.Certificate, a.cert.Raw)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return port, &hits
}

func TestCertificates(t *testing.T) {
	day := 24 * time.Hour
	now := time.Now()
	caTemplate := func(name string, end time.Duration) x509.Certificate {
		return x509.Certificate{Subject: pkix.Name{CommonName: name}, NotAfter: now.Add(end), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	leaf := func(name string, end time.Duration) x509.Certificate {
		return x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotAfter: now.Add(end)}
	}
	root := issue(t, nil, caTemplate("Test Root", 1000*day))
	stranger := issue(t, nil, caTemplate("Stranger", 1000*day))
	middle := issue(t, root, caTemplate("Middle", 20*day))
	future := leaf("localhost", 90*day)
	future.NotBefore = now.Add(day)

	ca := func(c *config.Check) {
		c.Certificate.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw}))
	}
	for name, tc := range map[string]struct {
		chain []*authority
		want  []string // parts of the error, none means valid
		days  int
	}{
		"valid":               {[]*authority{issue(t, root, leaf("localhost", 90*day))}, nil, 90},
		"expired":             {[]*authority{issue(t, root, leaf("localhost", -3*day))}, []string{"expired on"}, -3},
		"not yet valid":       {[]*authority{issue(t, root, future)}, []string{"not valid until"}, 90},
		"wrong host":          {[]*authority{issue(t, root, leaf("other.example", 90*day))}, []string{"is for other.example, not localhost"}, 90},
		"untrusted":           {[]*authority{issue(t, stranger, leaf("localhost", 90*day))}, []string{"not signed by a trusted authority"}, 90},
		"everything wrong":    {[]*authority{issue(t, stranger, leaf("other.example", -3*day))}, []string{"expired on", "is for other.example", "not signed by"}, -3},
		"intermediate sooner": {[]*authority{issue(t, middle, leaf("localhost", 90*day)), middle}, nil, 20},
	} {
		t.Run(name, func(t *testing.T) {
			port, hits := serve(t, tc.chain...)
			for _, target := range []string{"url: 'https://localhost:" + port + "', request: {bearer_token: hidden}", "type: tls, address: 'localhost:" + port + "'"} {
				hits.Store(0)
				c := check(t, target)
				ca(c)
				r := run(c, loopback)
				if (len(tc.want) == 0) != (r.Failure == OK) || (len(tc.want) > 0 && r.Failure != BadCert) {
					t.Fatalf("%s: %q %q", c.Type, r.Failure, r.Error)
				}
				for _, w := range tc.want {
					if !strings.Contains(r.Error, w) {
						t.Errorf("%s: %q does not mention %q", c.Type, r.Error, w)
					}
				}
				if r.Cert == nil {
					t.Fatal("certificate details missing")
				}
				if got := r.Cert.NotAfter.Sub(now).Round(day) / day; int(got) != tc.days {
					t.Errorf("%s: expires in %d days, want %d", c.Type, got, tc.days)
				}
				if len(tc.want) > 0 && hits.Load() > 0 {
					t.Error("a request with a token was sent to a server with a bad certificate")
				}
				if r.Timing.TLS == 0 {
					t.Error("TLS time not measured")
				}
			}
		})
	}
}

func TestServerNameAppliesOnlyToTheTarget(t *testing.T) {
	root := issue(t, nil, x509.Certificate{Subject: pkix.Name{CommonName: "R"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true})
	port, _ := serve(t, issue(t, root, x509.Certificate{DNSNames: []string{"inside.example"}, NotAfter: time.Now().Add(time.Hour)}))
	c := check(t, "url: 'https://localhost:"+port+"', certificate: {server_name: inside.example}")
	c.Certificate.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw}))
	if r := run(c, loopback); r.Failure != OK {
		t.Error(r.Error)
	}
	if err := New(c, nil, asIs).tlsConfig("elsewhere.example", false, &seenCert{}); err.ServerName != "elsewhere.example" {
		t.Error("server_name leaked to a redirect target")
	}
}

func TestTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := check(t, "type: tcp, address: '"+l.Addr().String()+"'")
	if r := run(c, loopback); r.Failure != OK || r.Timing.Connect == 0 {
		t.Errorf("open port: %+v", r)
	}
	l.Close()
	if r := run(c, loopback); r.Failure != Down || r.Error != "connection refused" {
		t.Errorf("closed port: %q %q", r.Failure, r.Error)
	}
	r := run(check(t, "url: 'http://no-such-host.invalid'"), nil)
	if !strings.HasPrefix(r.Error, "cannot look up no-such-host.invalid") {
		t.Errorf("unknown host: %q", r.Error)
	}
}

func asIs(s string) string { return s }
