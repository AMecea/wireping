// Package dashboard serves the web pages of a node and the API behind them.
package dashboard

import (
	"bytes"
	"compress/gzip"
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/net/netutil"

	"wireping/internal/cluster"
	"wireping/internal/limit"
)

const (
	maxConnections = 200
	maxRequest     = 256 << 10
	retryPort      = 30 * time.Second
)

// The compiled front end. See web/README.md for how to change it.
//
//go:embed dist
var dist embed.FS

// Options say where people reach the dashboard.
type Options struct {
	Address  string // on this machine only
	External string // https address of a reverse proxy on this machine, or empty
	Version  string
}

// Check looks for mistakes, before anything else is started.
func (o Options) Check() error {
	if _, err := loopback(o.Address); err != nil {
		return err
	}
	_, err := origin(o.External)
	return err
}

// loopback returns the address to listen on. All others are refused: the pages
// are not encrypted, so passwords could be read on the way.
func loopback(address string) (string, error) {
	refuse := fmt.Errorf("the dashboard can only listen on this machine, such as 127.0.0.1:8080, and not on %q: use an SSH tunnel, or a reverse proxy with -dashboard-url", address)
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", refuse
	}
	if host == "localhost" {
		host = "127.0.0.1" // whatever the name means here
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() || ip.Zone() != "" {
		return "", refuse
	}
	return net.JoinHostPort(host, port), nil
}

// origin returns the external address in the form that browsers send.
func origin(external string) (string, error) {
	if external == "" {
		return "", nil
	}
	u, err := url.Parse(external)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("the external address of the dashboard must look like https://wireping.example.com, without a path, and not like %q", external)
	}
	return "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443"), nil
}

type server struct {
	node     *cluster.Node
	opt      Options
	external string // origin, or empty
	sessions *sessions
	cache    *cache
	streams  *crowd
	changes  *limit.Limiter // by user: each one is written on every node
	stop     <-chan struct{}
	files    map[string]*file
	routes   *http.ServeMux
}

func newServer(n *cluster.Node, opt Options, stop <-chan struct{}) *server {
	external, _ := origin(opt.External)
	s := &server{node: n, opt: opt, external: external, sessions: newSessions(n), cache: newCache(), streams: newCrowd(maxStreams, ownStreams), changes: limit.New(60, 2*time.Second), stop: stop, files: load(dist)}
	s.routes = s.api()
	return s
}

// Serve runs until ctx ends. A port that is in use does not stop the node: its
// checks are more important than the pages about them.
func Serve(ctx context.Context, n *cluster.Node, opt Options) {
	address, err := loopback(opt.Address)
	if err != nil {
		slog.Error("no dashboard", "error", err)
		return
	}
	var l net.Listener
	for told := false; l == nil; {
		if l, err = net.Listen("tcp", address); err == nil {
			break
		}
		if !told {
			slog.Error("the dashboard cannot start yet, choose another address with -dashboard if this stays", "error", err)
			told = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryPort):
		}
	}
	if a, ok := l.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		l.Close()
		slog.Error("no dashboard: it would be reachable from the network", "address", l.Addr())
		return
	}
	slog.Info("the dashboard is ready", "address", "http://"+l.Addr().String(), "external", opt.External)
	web := &http.Server{Handler: newServer(n, opt, ctx.Done()), ErrorLog: log.New(io.Discard, "", 0), MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute}
	stop := context.AfterFunc(ctx, func() { web.Close() })
	defer stop()
	if err := web.Serve(netutil.LimitListener(l, maxConnections)); !errors.Is(err, http.ErrServerClosed) {
		slog.Error("the dashboard stopped", "error", err)
	}
}

const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
	h.Set("Cache-Control", "no-store")
	if s.external != "" && s.isExternal(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	// Another site can give its own name the address 127.0.0.1, and would then
	// count as the same site as the dashboard.
	if !s.isExternal(r) && !isLoopbackHost(r.Host) {
		fail(w, http.StatusMisdirectedRequest, "open the dashboard with the address 127.0.0.1 or localhost, or set -dashboard-url")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if from := r.Header.Get("Sec-Fetch-Site"); from != "" && from != "same-origin" && from != "none" {
			fail(w, http.StatusForbidden, "requests from other sites are not allowed")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("Origin") != s.origin(r) {
			fail(w, http.StatusForbidden, "requests from other sites are not allowed; a reverse proxy has to pass on the Host header")
			return
		}
		s.routes.ServeHTTP(w, r)
		return
	}
	s.static(w, r)
}

func (s *server) isExternal(r *http.Request) bool {
	return s.external != "" && "https://"+strings.TrimSuffix(strings.ToLower(r.Host), ":443") == s.external
}

// origin is what a browser says about requests from our own pages.
func (s *server) origin(r *http.Request) string {
	if s.isExternal(r) {
		return s.external
	}
	return "http://" + r.Host
}

func isLoopbackHost(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return strings.EqualFold(host, "localhost") || err == nil && ip.IsLoopback()
}

// client is the address that a request comes from. Only our own reverse proxy
// is believed when it names another one.
func (s *server) client(r *http.Request) string {
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.isExternal(r) {
		all := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if last := strings.TrimSpace(all[len(all)-1]); last != "" { // the one that our proxy added
			from = last
		}
	}
	ip, err := netip.ParseAddr(from)
	if err != nil {
		return "unknown"
	}
	if ip = ip.Unmap(); ip.Is6() { // some people get a network of this size
		p, _ := ip.Prefix(48)
		return p.String()
	}
	return ip.String()
}

type file struct {
	kind        string
	plain, gzip []byte
	keep        bool // the name changes with the content
}

func load(from fs.FS) map[string]*file {
	files := map[string]*file{}
	fs.WalkDir(from, "dist", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(from, name)
		if err != nil {
			return err
		}
		ext := path.Ext(name)
		f := &file{kind: mime.TypeByExtension(ext), plain: b, keep: ext != ".html"}
		switch ext { // the same on every system, whatever its own list says
		case ".js":
			f.kind = "text/javascript; charset=utf-8"
		case ".css":
			f.kind = "text/css; charset=utf-8"
		case ".html":
			f.kind = "text/html; charset=utf-8"
		case ".svg":
			f.kind = "image/svg+xml"
		case ".woff2":
			f.kind = "font/woff2"
		}
		if ext != ".woff2" {
			f.gzip = compress(b)
		}
		files["/"+strings.TrimPrefix(name, "dist/")] = f
		return nil
	})
	return files
}

func compress(b []byte) []byte {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	z.Write(b)
	z.Close()
	return out.Bytes()
}

func (s *server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	name := r.URL.Path
	if name == "/" {
		name = "/index.html"
	}
	f := s.files[name]
	if f == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if f.keep {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	send(w, r, f.kind, f.plain, f.gzip)
}

func send(w http.ResponseWriter, r *http.Request, kind string, plain, zipped []byte) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Vary", "Accept-Encoding")
	if zipped != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		plain = zipped
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(plain)))
	w.Write(plain)
}
