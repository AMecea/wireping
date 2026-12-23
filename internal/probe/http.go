package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wireping/internal/config"
)

func (p *Prober) http(ctx context.Context, r *Result, seen *seenCert) error {
	c := p.check
	target, err := url.Parse(c.URL)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		// No proxy: it would connect on our behalf and bypass the address guard.
		DialContext: p.dialer.DialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := p.dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(addr)
			cfg := p.tlsConfig(host, addr == hostPort(target), seen)
			cfg.NextProtos = []string{"h2", "http/1.1"}
			return tls.Client(conn, cfg), nil // the transport does the handshake
		},
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 256 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !*c.Request.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if sameOrigin(req.URL, target) {
			return nil
		}
		// Leaving the target: configured headers and bodies may hold secrets.
		if req.Body != nil && req.Body != http.NoBody {
			return fmt.Errorf("redirected to %s, and the request body is not sent to another site", req.URL.Host)
		}
		for k := range c.Request.Headers {
			req.Header.Del(k)
		}
		req.Header.Del("Authorization")
		req.Header.Set("User-Agent", userAgent)
		return nil
	}}

	req, err := http.NewRequestWithContext(ctx, c.Request.Method, c.URL, strings.NewReader(c.Request.Body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	if a := c.Request.BasicAuth; a != nil {
		req.SetBasicAuth(a.Username, a.Password)
	}
	if t := c.Request.BearerToken; t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	for k, v := range c.Request.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}

	var tm timer
	res, err := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, tm.trace())))
	defer func() { tm.save(&r.Timing) }()
	if err != nil {
		return err
	}
	defer res.Body.Close()
	r.Status = res.StatusCode

	start := time.Now()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	r.Timing.Download = time.Since(start)
	if err != nil {
		return fmt.Errorf("response was cut off: %w", err)
	}
	return p.match(ctx, res, body)
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(hostPort(a), hostPort(b))
}

// match reports the first expectation the response does not meet.
func (p *Prober) match(ctx context.Context, res *http.Response, body []byte) error {
	e := &p.check.Expect
	show := func(got string) string { return clean(p.hide(got), 100) } // before it is cut off in the middle of a secret
	if !slices.ContainsFunc(e.Status, func(s config.StatusRange) bool {
		return res.StatusCode >= s.Min && res.StatusCode <= s.Max
	}) {
		return fmt.Errorf("status %d, expected %s", res.StatusCode, join(e.Status))
	}
	for _, k := range sortedKeys(e.Headers) {
		if got := strings.Join(res.Header.Values(k), ", "); !strings.Contains(strings.ToLower(got), strings.ToLower(e.Headers[k])) {
			return fmt.Errorf("header %s is %q, expected %q", k, show(got), e.Headers[k])
		}
	}
	if e.BodyContains != "" && !bytes.Contains(body, []byte(e.BodyContains)) {
		return fmt.Errorf("response does not contain %q", e.BodyContains)
	}
	if e.BodyMatches != nil {
		if ok, err := e.BodyMatches.MatchWithin(ctx, body); err != nil {
			return errors.New("the response arrived, but comparing it with the pattern took too long")
		} else if !ok {
			return fmt.Errorf("response does not match %q", e.BodyMatches)
		}
	}
	if len(e.JSON) == 0 {
		return nil
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		if len(body) == maxBody {
			return errors.New("response is larger than 1 MB, so its JSON cannot be read")
		}
		return errors.New("response is not valid JSON")
	}
	for _, path := range sortedKeys(e.JSON) {
		got, ok := lookup(doc, path)
		if !ok {
			return fmt.Errorf("JSON has no value at %s", path)
		}
		if g, w := scalar(got), scalar(e.JSON[path]); g != w {
			return fmt.Errorf("JSON %s is %s, expected %s", path, show(g), w)
		}
	}
	return nil
}

// lookup follows a path such as database.nodes.0.status.
func lookup(v any, path string) (any, bool) {
	for part := range strings.SplitSeq(path, ".") {
		switch t := v.(type) {
		case map[string]any:
			next, ok := t[part]
			if !ok {
				return nil, false
			}
			v = next
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(t) {
				return nil, false
			}
			v = t[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// scalar gives YAML and JSON values the same text, so 1 equals 1.0 but not "1".
func scalar(v any) string {
	switch n := v.(type) {
	case int:
		v = float64(n)
	case uint64:
		v = float64(n)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func join[T fmt.Stringer](list []T) string {
	var s []string
	for _, v := range list {
		s = append(s, v.String())
	}
	return strings.Join(s, ", ")
}

// timer adds up where the time went, over all redirects.
type timer struct {
	mu                       sync.Mutex // the dialer may call hooks concurrently
	dns, connect, tls, wrote time.Time
	sum                      Timing
}

func (t *timer) trace() *httptrace.ClientTrace {
	begin := func(at *time.Time) {
		t.mu.Lock()
		defer t.mu.Unlock()
		if at.IsZero() {
			*at = time.Now()
		}
	}
	end := func(at *time.Time, total *time.Duration) {
		t.mu.Lock()
		defer t.mu.Unlock()
		if !at.IsZero() {
			*total += time.Since(*at)
			*at = time.Time{}
		}
	}
	return &httptrace.ClientTrace{
		DNSStart:     func(httptrace.DNSStartInfo) { begin(&t.dns) },
		DNSDone:      func(httptrace.DNSDoneInfo) { end(&t.dns, &t.sum.DNS) },
		ConnectStart: func(string, string) { begin(&t.connect) },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				end(&t.connect, &t.sum.Connect)
			}
		},
		TLSHandshakeStart:    func() { begin(&t.tls) },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { end(&t.tls, &t.sum.TLS) },
		WroteRequest:         func(httptrace.WroteRequestInfo) { begin(&t.wrote) },
		GotFirstResponseByte: func() { end(&t.wrote, &t.sum.Wait) },
	}
}

func (t *timer) save(out *Timing) {
	t.mu.Lock()
	defer t.mu.Unlock()
	out.DNS, out.Connect, out.TLS, out.Wait = t.sum.DNS, t.sum.Connect, t.sum.TLS, t.sum.Wait
}
