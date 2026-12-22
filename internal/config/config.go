// Package config loads and validates the YAML configuration.
package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type Config struct {
	Node          string `yaml:"node"`
	DataDir       string `yaml:"data_dir"`
	Organizations []*Org `yaml:"organizations"`
}

// Org is a tenant. It owns its checks, secrets and alert destinations.
type Org struct {
	ID           string              `yaml:"id"`
	Name         string              `yaml:"name"`
	Limits       Limits              `yaml:"limits"`
	AllowPrivate []netip.Prefix      `yaml:"allow_private"`
	Secrets      map[string]string   `yaml:"secrets"`
	Destinations []*Destination      `yaml:"destinations"`
	Alerts       []string            `yaml:"alerts"`
	TagAlerts    map[string][]string `yaml:"tag_alerts"`
	PausedTags   []string            `yaml:"paused_tags"`
	Checks       []*Check            `yaml:"checks"`
}

type Limits struct {
	Checks      int           `yaml:"checks"`
	MinInterval time.Duration `yaml:"min_interval"`
}

type Destination struct {
	Name       string `yaml:"name"`
	Type       string `yaml:"type"` // slack or pagerduty
	URL        string `yaml:"url"`
	RoutingKey string `yaml:"routing_key"`
	Region     string `yaml:"region"` // pagerduty: us (default) or eu
}

const (
	TypeHTTP = "http"
	TypeTCP  = "tcp"
	TypeTLS  = "tls"

	DestSlack     = "slack"
	DestPagerDuty = "pagerduty"
)

type Check struct {
	ID          string        `yaml:"id"`
	Name        string        `yaml:"name"`
	Type        string        `yaml:"type"`
	URL         string        `yaml:"url"`
	Address     string        `yaml:"address"`
	Tags        []string      `yaml:"tags"`
	Interval    time.Duration `yaml:"interval"`
	Timeout     time.Duration `yaml:"timeout"`
	Retries     *int          `yaml:"retries"`
	RetryDelay  time.Duration `yaml:"retry_delay"`
	Paused      bool          `yaml:"paused"`
	Alerts      []string      `yaml:"alerts"`
	Request     Request       `yaml:"request"`
	Expect      Expect        `yaml:"expect"`
	Certificate Certificate   `yaml:"certificate"`
}

type Request struct {
	Method            string            `yaml:"method"`
	Headers           map[string]string `yaml:"headers"`
	Body              string            `yaml:"body"`
	BasicAuth         *BasicAuth        `yaml:"basic_auth"`
	BearerToken       string            `yaml:"bearer_token"`
	FollowRedirects   *bool             `yaml:"follow_redirects"`
	ClientCertificate *ClientCert       `yaml:"client_certificate"`
}

type BasicAuth struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type ClientCert struct {
	Cert string `yaml:"cert"` // PEM
	Key  string `yaml:"key"`  // PEM
}

type Expect struct {
	Status          []StatusRange     `yaml:"status"`
	Headers         map[string]string `yaml:"headers"`
	BodyContains    string            `yaml:"body_contains"`
	BodyMatches     *Regexp           `yaml:"body_matches"`
	JSON            map[string]any    `yaml:"json"`
	MaxResponseTime time.Duration     `yaml:"max_response_time"`
}

type Certificate struct {
	WarnDays   []int  `yaml:"warn_days"`
	ServerName string `yaml:"server_name"`
	CA         string `yaml:"ca"` // PEM
}

// StatusRange accepts 200, 2xx or 200-299.
type StatusRange struct{ Min, Max int }

func (s *StatusRange) UnmarshalText(b []byte) error {
	t := strings.ToLower(string(b))
	if len(t) == 3 && strings.HasSuffix(t, "xx") {
		t = t[:1] + "00-" + t[:1] + "99"
	}
	lo, hi, ok := strings.Cut(t, "-")
	if !ok {
		hi = lo
	}
	var err1, err2 error
	s.Min, err1 = strconv.Atoi(lo)
	s.Max, err2 = strconv.Atoi(hi)
	if err1 != nil || err2 != nil || s.Min < 100 || s.Max > 599 || s.Min > s.Max {
		return fmt.Errorf("invalid status %q: use 200, 2xx or 200-299", b)
	}
	return nil
}

func (s StatusRange) String() string {
	if s.Min == s.Max {
		return strconv.Itoa(s.Min)
	}
	return fmt.Sprintf("%d-%d", s.Min, s.Max)
}

type Regexp struct{ *regexp.Regexp }

func (r *Regexp) UnmarshalText(b []byte) (err error) {
	r.Regexp, err = regexp.Compile(string(b))
	return err
}

// Target is what the check connects to, for display.
func (c *Check) Target() string {
	if c.Type == TypeHTTP {
		return c.URL
	}
	return c.Address
}

// Load reads, fills in defaults, resolves secrets and validates.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Config, error) {
	var c Config
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if c.Node == "" {
		c.Node = "master"
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	if len(c.Organizations) == 0 {
		return nil, errors.New("no organizations configured")
	}
	var errs []error
	seen := map[string]bool{}
	for i, o := range c.Organizations {
		if o == nil || !idPattern.MatchString(o.ID) {
			errs = append(errs, fmt.Errorf("organization %d: id is required, using lowercase letters, digits and dashes", i+1))
			continue
		}
		if seen[o.ID] {
			errs = append(errs, fmt.Errorf("organization %s: duplicate id", o.ID))
		}
		seen[o.ID] = true
		for _, err := range o.prepare() {
			errs = append(errs, fmt.Errorf("organization %s: %w", o.ID, err))
		}
	}
	return &c, errors.Join(errs...)
}

var (
	idPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	tagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,62}$`)
	nonSlug    = regexp.MustCompile(`[^a-z0-9]+`)
	reference  = regexp.MustCompile(`\$\{(\w+):([^}]*)\}`)
)

func (o *Org) prepare() (errs []error) {
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if o.Name == "" {
		o.Name = o.ID
	}
	if o.Limits.Checks == 0 {
		o.Limits.Checks = 50
	}
	if o.Limits.MinInterval == 0 {
		o.Limits.MinInterval = 10 * time.Second
	}
	for name, v := range o.Secrets {
		v, err := expand(v, external)
		if err != nil {
			add("secret %s: %w", name, err)
		}
		o.Secrets[name] = v
	}

	names := map[string]bool{}
	for i, d := range o.Destinations {
		if d == nil || d.Name == "" {
			add("destination %d: name is required", i+1)
			continue
		}
		if names[d.Name] {
			add("destination %s: duplicate name", d.Name)
		}
		names[d.Name] = true
		if err := d.prepare(); err != nil {
			add("destination %s: %w", d.Name, err)
		}
	}
	known := func(where string, list []string) {
		for _, n := range list {
			if !names[n] {
				add("%s: unknown destination %q", where, n)
			}
		}
	}
	known("alerts", o.Alerts)
	for tag, list := range o.TagAlerts {
		known("tag_alerts "+tag, list)
	}

	if len(o.Checks) > o.Limits.Checks {
		add("%d checks exceed the limit of %d", len(o.Checks), o.Limits.Checks)
	}
	ids := map[string]bool{}
	for i, c := range o.Checks {
		if c == nil || c.Name == "" {
			add("check %d: name is required", i+1)
			continue
		}
		for _, err := range c.prepare(o) {
			add("check %q: %w", c.Name, err)
		}
		if ids[c.ID] {
			add("check %q: duplicate id %q, set a different id", c.Name, c.ID)
		}
		ids[c.ID] = true
		known(fmt.Sprintf("check %q alerts", c.Name), c.Alerts)
	}
	return errs
}

func (d *Destination) prepare() (err error) {
	switch d.Type {
	case DestSlack:
		if d.URL, err = expand(d.URL, external); err != nil {
			return err
		}
		// Fixed host: a destination must not be a way to reach other addresses.
		if u, err := url.Parse(d.URL); err != nil || u.Scheme != "https" || u.Host != "hooks.slack.com" {
			return errors.New("url must start with https://hooks.slack.com/")
		}
	case DestPagerDuty:
		if d.RoutingKey, err = expand(d.RoutingKey, external); err != nil {
			return err
		}
		if d.RoutingKey == "" {
			return errors.New("routing_key is required")
		}
		if d.Region != "" && d.Region != "us" && d.Region != "eu" {
			return errors.New("region must be us or eu")
		}
	default:
		return fmt.Errorf("type must be %s or %s", DestSlack, DestPagerDuty)
	}
	return nil
}

func (c *Check) prepare(o *Org) (errs []error) {
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.ID == "" {
		c.ID = strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(c.Name), "-"), "-")
	}
	if !idPattern.MatchString(c.ID) {
		add("id %q must use lowercase letters, digits and dashes", c.ID)
	}
	for _, t := range c.Tags {
		if !tagPattern.MatchString(t) {
			add("invalid tag %q", t)
		}
	}
	if c.Interval == 0 {
		c.Interval = max(30*time.Second, o.Limits.MinInterval)
	}
	if c.Interval < o.Limits.MinInterval {
		add("interval %s is below the organization minimum of %s", c.Interval, o.Limits.MinInterval)
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	if c.Timeout < 0 || c.Timeout > time.Minute {
		add("timeout must be at most 1m")
	}
	if c.Retries == nil {
		c.Retries = new(3) // one node has nobody to confirm a failure, so it asks again
	}
	if *c.Retries < 0 || *c.Retries > 10 {
		add("retries must be between 0 and 10")
	}
	if c.RetryDelay == 0 {
		c.RetryDelay = 5 * time.Second
	}
	if c.RetryDelay < time.Second {
		add("retry_delay must be at least 1s")
	}

	if c.Type == "" && c.URL != "" {
		c.Type = TypeHTTP
	}
	switch c.Type {
	case TypeHTTP:
		u, err := url.Parse(c.URL)
		switch {
		case c.Address != "":
			add("http checks use url, not address")
		case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https"):
			add("url must start with http:// or https://")
		case u.User != nil || reference.MatchString(c.URL):
			add("url must not contain credentials, use request headers or basic_auth")
		}
	case TypeTCP, TypeTLS:
		if c.URL != "" {
			add("%s checks use address, not url", c.Type)
		}
		if _, port, err := net.SplitHostPort(c.Address); err != nil || port == "" {
			add("address must be host:port")
		}
	default:
		add("type must be http, tcp or tls")
	}
	errs = append(errs, c.prepareRequest(o)...)
	return errs
}

func (c *Check) prepareRequest(o *Org) (errs []error) {
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	secret := func(where string, v *string) {
		s, err := expand(*v, func(kind, name string) (string, error) {
			if kind != "secret" {
				return "", fmt.Errorf("checks can only use ${secret:name}, not ${%s:...}", kind)
			}
			if s, ok := o.Secrets[name]; ok {
				return s, nil
			}
			return "", fmt.Errorf("unknown secret %q", name)
		})
		if err != nil {
			add("%s: %w", where, err)
		}
		*v = s
	}
	r := &c.Request
	r.Method = strings.ToUpper(r.Method)
	if r.Method == "" {
		r.Method = "GET"
	}
	if r.FollowRedirects == nil {
		r.FollowRedirects = new(true)
	}
	for k, v := range r.Headers {
		secret("header "+k, &v)
		if strings.ContainsAny(k+v, "\r\n") {
			add("header %s: must not contain line breaks", k)
		}
		r.Headers[k] = v
	}
	secret("body", &r.Body)
	secret("bearer_token", &r.BearerToken)
	if r.BasicAuth != nil {
		secret("basic_auth username", &r.BasicAuth.Username)
		secret("basic_auth password", &r.BasicAuth.Password)
	}
	if cc := r.ClientCertificate; cc != nil {
		secret("client certificate", &cc.Cert)
		secret("client certificate key", &cc.Key)
		if _, err := tls.X509KeyPair([]byte(cc.Cert), []byte(cc.Key)); err != nil {
			add("client_certificate: not a valid PEM certificate and key pair")
		}
	}
	if len(c.Expect.Status) == 0 {
		c.Expect.Status = []StatusRange{{200, 399}}
	}
	secret("certificate ca", &c.Certificate.CA)
	if ca := c.Certificate.CA; ca != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(ca)) {
		add("certificate ca: not a valid PEM certificate")
	}
	if c.Certificate.WarnDays == nil {
		c.Certificate.WarnDays = []int{30, 14, 7, 3, 1}
	}
	slices.Sort(c.Certificate.WarnDays)
	if d := c.Certificate.WarnDays; len(d) > 0 && d[0] < 1 {
		add("warn_days must be positive")
	}
	return errs
}

// expand replaces ${kind:name} references using lookup.
func expand(s string, lookup func(kind, name string) (string, error)) (string, error) {
	var first error
	out := reference.ReplaceAllStringFunc(s, func(m string) string {
		p := reference.FindStringSubmatch(m)
		v, err := lookup(p[1], p[2])
		if err != nil && first == nil {
			first = err
		}
		return v
	})
	return out, first
}

// external resolves references in settings only the platform admin writes.
func external(kind, name string) (string, error) {
	switch kind {
	case "env":
		if v, ok := os.LookupEnv(name); ok {
			return v, nil
		}
		return "", fmt.Errorf("environment variable %s is not set", name)
	case "file":
		b, err := os.ReadFile(name)
		return strings.TrimRight(string(b), "\r\n"), err
	}
	return "", fmt.Errorf("unknown reference ${%s:...}, use env or file", kind)
}

// PausedCheck reports whether the check, or one of its tags, is paused.
func (o *Org) PausedCheck(c *Check) bool {
	return c.Paused || slices.ContainsFunc(c.Tags, func(t string) bool { return slices.Contains(o.PausedTags, t) })
}

// AlertsFor returns where a check's alerts go: its own list, else its tags',
// else the organization default. The same target is never returned twice.
func (o *Org) AlertsFor(c *Check) []*Destination {
	names := c.Alerts
	if len(names) == 0 {
		for _, t := range c.Tags {
			names = append(names, o.TagAlerts[t]...)
		}
	}
	if len(names) == 0 {
		names = o.Alerts
	}
	var out []*Destination
	for _, n := range names {
		d := o.Destination(n)
		if d != nil && !slices.ContainsFunc(out, func(e *Destination) bool {
			return e.Type == d.Type && e.URL == d.URL && e.RoutingKey == d.RoutingKey
		}) {
			out = append(out, d)
		}
	}
	return out
}

func (o *Org) Destination(name string) *Destination {
	for _, d := range o.Destinations {
		if d.Name == name {
			return d
		}
	}
	return nil
}

func (c *Config) Org(id string) *Org {
	for _, o := range c.Organizations {
		if o.ID == id {
			return o
		}
	}
	return nil
}
