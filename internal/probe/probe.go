// Package probe runs one check once and reports what happened.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"wireping/internal/config"
)

type Failure string

const (
	OK        Failure = ""
	Down      Failure = "down"
	BadCert   Failure = "certificate"
	Unable    Failure = "unable" // this machine could not run the check, which says nothing about the target
	maxBody           = 1 << 20
	maxError          = 300
	userAgent         = "wireping/1"
)

type Timing struct{ DNS, Connect, TLS, Wait, Download, Total time.Duration }

type Result struct {
	At      time.Time
	Failure Failure
	Error   string // why it failed
	Status  int    // HTTP status, if any
	Slow    bool   // succeeded, but over max_response_time
	Timing  Timing
	Cert    *CertInfo // the target's own certificate, if it presented one
}

// seenCert outlives the probe: a handshake may still be running when a request
// times out, so it must not write to the returned Result.
type seenCert struct {
	mu   sync.Mutex
	info *CertInfo
}

func (s *seenCert) set(i *CertInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.info == nil {
		s.info = i
	}
}

func (s *seenCert) get() *CertInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}

// Prober runs one configured check.
type Prober struct {
	check  *config.Check
	allow  []netip.Prefix
	dialer *net.Dialer
	roots  *x509.CertPool // nil means the system's
	client []tls.Certificate
	hide   func(string) string
}

// New prepares a check. Targets can repeat what they were sent, so hide has to
// take the secrets out of a text. Nothing that Run returns has them.
func New(c *config.Check, allowPrivate []netip.Prefix, hide func(string) string) *Prober {
	p := &Prober{check: c, allow: allowPrivate, dialer: newDialer(allowPrivate), hide: hide}
	if ca := c.Certificate.CA; ca != "" {
		p.roots = x509.NewCertPool()
		p.roots.AppendCertsFromPEM([]byte(ca))
	}
	if cc := c.Request.ClientCertificate; cc != nil {
		if pair, err := tls.X509KeyPair([]byte(cc.Cert), []byte(cc.Key)); err == nil { // validated on load
			p.client = []tls.Certificate{pair}
		}
	}
	return p
}

func (p *Prober) Run(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.check.Timeout)
	defer cancel()
	r := Result{At: time.Now()}
	var (
		err  error
		seen seenCert
	)
	switch p.check.Type {
	case config.TypeHTTP:
		err = p.http(ctx, &r, &seen)
	case config.TypeICMP:
		err = p.ping(ctx, &r)
	default:
		err = p.connect(ctx, &r, &seen)
	}
	r.Timing.Total = time.Since(r.At)
	if cert := seen.get(); cert != nil {
		shown := *cert
		shown.Issuer = p.hide(shown.Issuer)
		r.Cert = &shown
	}
	if err != nil {
		r.Failure = Down
		var ce *CertError
		var le *LocalError
		if errors.As(err, &ce) {
			r.Failure = BadCert
		} else if errors.As(err, &le) {
			r.Failure = Unable
		}
		r.Error = p.explain(err)
		return r
	}
	limit := p.check.Expect.MaxResponseTime
	r.Slow = limit > 0 && r.Timing.Total > limit
	return r
}

// connect handles tcp, tls and udp checks.
func (p *Prober) connect(ctx context.Context, r *Result, seen *seenCert) error {
	network, took := "tcp", &r.Timing.Connect
	if p.check.Type == config.TypeUDP {
		network, took = "udp", &r.Timing.DNS // connecting sends nothing, the time goes into the lookup
	}
	conn, err := p.dialer.DialContext(ctx, network, p.check.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	*took = time.Since(r.At)
	if p.check.Type != config.TypeTLS {
		if len(p.check.Expect.Reply) == 0 { // only a tcp check can do without
			return nil
		}
		return p.exchange(ctx, conn, r)
	}
	start := time.Now()
	host, _, _ := net.SplitHostPort(p.check.Address)
	err = tls.Client(conn, p.tlsConfig(host, true, seen)).HandshakeContext(ctx)
	r.Timing.TLS = time.Since(start)
	return err
}

// tlsConfig verifies certificates itself so that details of an invalid one can
// still be reported. The handshake fails on any problem, before a request with
// secrets is sent. own is false for hosts reached through a redirect.
func (p *Prober) tlsConfig(host string, own bool, seen *seenCert) *tls.Config {
	name := host
	cfg := &tls.Config{InsecureSkipVerify: true}
	if own {
		cfg.Certificates = p.client
		if s := p.check.Certificate.ServerName; s != "" {
			name = s
		}
	}
	cfg.ServerName = name
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		info, err := inspect(cs, name, p.roots, time.Now())
		if own {
			seen.set(info)
		}
		return err
	}
	return cfg
}

// explain turns an error into one short line. It never includes the request.
func (p *Prober) explain(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var (
		dns     *net.DNSError
		blocked *BlockedError
		cert    *CertError
		ne      net.Error
	)
	s := err.Error()
	switch {
	case errors.As(err, &blocked):
		s = blocked.Error()
	case errors.As(err, &cert):
		s = cert.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		s = fmt.Sprintf("no answer within %s", p.check.Timeout)
	case errors.As(err, &dns):
		s = fmt.Sprintf("cannot look up %s: %s", dns.Name, dns.Err)
	case errors.Is(err, syscall.ECONNREFUSED):
		s = "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		s = "connection reset"
	}
	return clean(p.hide(s), maxError)
}

// clean makes text from a remote server safe to log and send.
func clean(s string, limit int) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsPrint(c) {
			return c
		}
		return ' '
	}, strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return s
}
