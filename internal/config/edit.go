package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Edit is one change from the dashboard. Besides Org, one field is set. The
// rest of the configuration stays as it is, with comments and settings that the
// dashboard does not know.
type Edit struct {
	Org         string           `json:"org"`
	Check       *CheckForm       `json:"check,omitempty"`
	RemoveCheck *CheckRef        `json:"removeCheck,omitempty"`
	Secret      *SecretEdit      `json:"secret,omitempty"`
	Destination *DestinationEdit `json:"destination,omitempty"`
	Alerts      *[]string        `json:"alerts,omitempty"` // for checks without their own
	Tag         *TagEdit         `json:"tag,omitempty"`
	Name        *string          `json:"name,omitempty"`

	// The platform's: they decide which addresses the nodes can reach.
	Limits *LimitsEdit `json:"limits,omitempty"`
	Create *string     `json:"create,omitempty"` // name of a new organization
}

// CheckForm holds the settings of a check that the dashboard can change. As
// long as nobody replaces them, hidden ones are only marked as set.
type CheckForm struct {
	ID  string `json:"id"`  // empty for a new check
	Rev string `json:"rev"` // of the definition that was changed

	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Target          string   `json:"target"`
	Tags            []string `json:"tags"`
	Interval        string   `json:"interval"`
	Timeout         string   `json:"timeout"`
	Retries         *int     `json:"retries"`
	Paused          bool     `json:"paused"`
	Alerts          []string `json:"alerts"`
	MaxResponseTime string   `json:"maxResponseTime"`

	Method      string   `json:"method"`
	Headers     []Header `json:"headers"`
	Body        Hidden   `json:"body"`
	Username    Hidden   `json:"username"`
	Password    Hidden   `json:"password"`
	BearerToken Hidden   `json:"bearerToken"`
	NoRedirects bool     `json:"noRedirects"`

	Status        string   `json:"status"` // such as 200, 3xx
	ExpectHeaders []Pair   `json:"expectHeaders"`
	BodyContains  string   `json:"bodyContains"`
	BodyMatches   string   `json:"bodyMatches"`
	JSON          []Pair   `json:"json"`
	WarnDays      []int    `json:"warnDays"`
	ServerName    string   `json:"serverName"`
	Send          Hidden   `json:"send"`
	SendHex       bool     `json:"sendHex"`
	Reply         string   `json:"reply"`
	ReplyHex      bool     `json:"replyHex"`
	Other         []string `json:"other"` // settings that stay as they are, only for display
}

// Hidden is a value that may contain a secret, so it never leaves the server.
type Hidden struct {
	Set   bool    `json:"set"`   // there is one, or it should stay
	Value *string `json:"value"` // the new one
}

type Header struct {
	Name  string  `json:"name"`
	Value *string `json:"value"` // nil keeps the one there is
}

type Pair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CheckRef struct {
	ID  string `json:"id"`
	Rev string `json:"rev"`
}

type SecretEdit struct {
	Name  string  `json:"name"`
	Value *string `json:"value"` // nil removes it
}

type DestinationEdit struct {
	Name   string  `json:"name"`
	Type   string  `json:"type"`
	Region string  `json:"region"`
	Chat   string  `json:"chat"`
	Value  *string `json:"value"` // address, key or token, nil keeps the one there is
	Remove bool    `json:"remove"`
}

type TagEdit struct {
	Tag    string   `json:"tag"`
	Alerts []string `json:"alerts"`
	Paused bool     `json:"paused"`
}

type LimitsEdit struct {
	Checks       int      `json:"checks"`
	MinInterval  string   `json:"minInterval"`
	AllowPrivate []string `json:"allowPrivate"`
}

// Needs returns the organization whose admins may make this change.
func (e *Edit) Needs() string {
	if e.Limits != nil || e.Create != nil {
		return PlatformOrg
	}
	return e.Org
}

// foreign references are only for files that the owner of a node applies. In an
// exported file, one written by somebody else would read that person's files.
var foreign = regexp.MustCompile(`\$\{(env|file|saved):`)

// ErrChanged means that an edit started from an older definition.
var ErrChanged = errors.New("somebody else changed this check in the meantime: open it again")

// Make applies the change to a configuration.
func (e *Edit) Make(current []byte) ([]byte, error) {
	if b, _ := json.Marshal(e); foreign.Match(b) {
		return nil, errors.New("${env:...} and ${file:...} only work in a file for wireping apply")
	}
	doc, cfg, err := open(current)
	if err != nil {
		return nil, err
	}
	top := doc.Content[0]
	if e.Create != nil {
		err = e.create(top)
	} else if o := cfg.Org(e.Org); o == nil || e.Org == PlatformOrg {
		err = errors.New("no such organization")
	} else {
		org := field(top, "organizations").Content[slices.Index(cfg.Organizations, o)]
		was := length(org)
		if err = e.change(org, o); err == nil && length(org) > max(was, maxOrg) {
			err = fmt.Errorf("the settings of an organization can have %d KB, and this would be more", maxOrg>>10)
		}
	}
	if err != nil {
		return nil, err
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if _, err := Parse(out); err != nil {
		return nil, own(err, e.Org)
	}
	return out, nil
}

// maxOrg bounds what the admins of one organization can store. Every change puts
// the whole configuration into the log of every node.
const maxOrg = 256 << 10

func length(n *yaml.Node) int {
	b, _ := yaml.Marshal(n)
	return len(b)
}

func short(what, s string) error {
	if utf8.RuneCountInString(s) > 100 {
		return fmt.Errorf("%s can have at most 100 characters", what)
	}
	return nil
}

// own keeps what an error says about one organization, without repeating its name.
func own(err error, org string) error {
	var lines []string
	for line := range strings.SplitSeq(err.Error(), "\n") {
		if rest, ok := strings.CutPrefix(line, "organization "+org+": "); ok {
			lines = append(lines, rest)
		}
	}
	if len(lines) == 0 {
		return errors.New("this change is not valid")
	}
	return errors.New(strings.Join(lines, "\n"))
}

// open reads a configuration in both forms. The list of organizations is in the
// same order in both.
func open(b []byte) (*yaml.Node, *Config, error) {
	cfg, err := Parse(b)
	if err != nil {
		return nil, nil, errors.New("the current configuration cannot be read, apply a new one from a file")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, err
	}
	plain(&doc)
	return &doc, cfg, nil
}

// plain replaces aliases with what they stand for, so that changing one place
// does not change another.
func plain(n *yaml.Node) {
	n.Anchor = ""
	for i, c := range n.Content {
		if c.Kind == yaml.AliasNode {
			c = clone(c.Alias)
			n.Content[i] = c
		}
		plain(c)
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Tag != "!!merge" {
			continue
		}
		merged := n.Content[i+1]
		n.Content = slices.Delete(n.Content, i, i+2)
		maps := []*yaml.Node{merged}
		if merged.Kind == yaml.SequenceNode {
			maps = merged.Content
		}
		for _, m := range maps {
			for k := 0; k+1 < len(m.Content); k += 2 {
				if field(n, m.Content[k].Value) == nil {
					n.Content = append(n.Content, m.Content[k], m.Content[k+1])
				}
			}
		}
		i -= 2
	}
}

func clone(n *yaml.Node) *yaml.Node {
	c := *n
	c.Content = nil
	for _, e := range n.Content {
		c.Content = append(c.Content, clone(e))
	}
	return &c
}

// set changes a field of a mapping. Values that mean nothing remove it.
func set(m *yaml.Node, name string, value any) {
	var n *yaml.Node
	switch v := value.(type) {
	case *yaml.Node:
		if v != nil && (v.Kind == yaml.ScalarNode || len(v.Content) > 0) {
			n = v
		}
	case string:
		if v != "" {
			n = scalarNode(v)
		}
	case []string:
		if len(v) > 0 {
			n = &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
			for _, s := range v {
				n.Content = append(n.Content, scalarNode(s))
			}
		}
	default: // numbers and booleans
		n = &yaml.Node{}
		n.Encode(v)
		n.Style = yaml.FlowStyle
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != name {
			continue
		}
		if n == nil {
			m.Content = slices.Delete(m.Content, i, i+2)
		} else if !same(n, m.Content[i+1]) { // otherwise its comments and style stay
			m.Content[i+1] = n
		}
		return
	}
	if n != nil {
		m.Content = append(m.Content, scalarNode(name), n)
	}
}

// when returns a value for set, or one that removes the field.
func when(ok bool, v any) any {
	if ok {
		return v
	}
	return ""
}

func scalarNode(s string) *yaml.Node {
	n := &yaml.Node{}
	n.SetString(s)
	return n
}

// sub returns a mapping or list below m, and adds it if there is none.
func sub(m *yaml.Node, name string, kind yaml.Kind) *yaml.Node {
	if n := field(m, name); n != nil && n.Kind == kind {
		n.Style = 0
		return n
	}
	n := &yaml.Node{Kind: kind}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == name { // null
			m.Content[i+1] = n
			return n
		}
	}
	m.Content = append(m.Content, scalarNode(name), n)
	return n
}

// drop removes a mapping or list that has become empty.
func drop(m *yaml.Node, name string) {
	if n := field(m, name); n != nil && n.Kind != yaml.ScalarNode && len(n.Content) == 0 {
		set(m, name, "")
	}
}

func (e *Edit) create(top *yaml.Node) error {
	if err := short("the name", *e.Create); err != nil {
		return err
	}
	org := &yaml.Node{Kind: yaml.MappingNode}
	set(org, "id", e.Org)
	set(org, "name", *e.Create)
	if e.Limits != nil {
		if err := e.Limits.make(org); err != nil {
			return err
		}
	}
	list := sub(top, "organizations", yaml.SequenceNode)
	list.Content = append(list.Content, org)
	return nil
}

func (e *Edit) change(org *yaml.Node, o *Org) error {
	switch {
	case e.Check != nil:
		return e.Check.make(org, o)
	case e.RemoveCheck != nil:
		i, err := findCheck(o, e.RemoveCheck.ID, e.RemoveCheck.Rev)
		if err != nil {
			return err
		}
		list := field(org, "checks")
		list.Content = slices.Delete(list.Content, i, i+1)
		drop(org, "checks")
	case e.Secret != nil:
		if !secretPattern.MatchString(e.Secret.Name) {
			return errors.New("the name of a secret can have letters, digits, dashes and underscores")
		}
		secrets := sub(org, "secrets", yaml.MappingNode)
		if v := e.Secret.Value; v == nil {
			set(secrets, e.Secret.Name, "")
		} else if *v == "" {
			return errors.New("the value is missing")
		} else {
			set(secrets, e.Secret.Name, *v)
		}
		drop(org, "secrets")
	case e.Destination != nil:
		return e.Destination.make(org, o)
	case e.Alerts != nil:
		set(org, "alerts", *e.Alerts)
	case e.Tag != nil:
		if !tagPattern.MatchString(e.Tag.Tag) {
			return fmt.Errorf("invalid tag %q", e.Tag.Tag)
		}
		set(sub(org, "tag_alerts", yaml.MappingNode), e.Tag.Tag, e.Tag.Alerts)
		drop(org, "tag_alerts")
		paused := slices.DeleteFunc(slices.Clone(o.PausedTags), func(t string) bool { return t == e.Tag.Tag })
		if e.Tag.Paused {
			paused = append(paused, e.Tag.Tag)
		}
		set(org, "paused_tags", paused)
	case e.Name != nil:
		if err := short("the name", *e.Name); err != nil {
			return err
		}
		set(org, "name", strings.TrimSpace(*e.Name))
	case e.Limits != nil:
		return e.Limits.make(org)
	default:
		return errors.New("nothing to change")
	}
	return nil
}

var secretPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)

func (l *LimitsEdit) make(org *yaml.Node) error {
	if l.Checks < 1 {
		return errors.New("the number of checks must be at least 1")
	}
	if err := duration("the shortest interval", l.MinInterval, time.Second); err != nil {
		return err
	}
	for _, p := range l.AllowPrivate {
		if _, err := netip.ParsePrefix(p); err != nil {
			return fmt.Errorf("%q is not a network such as 10.0.5.0/24", p)
		}
	}
	limits := sub(org, "limits", yaml.MappingNode)
	set(limits, "checks", l.Checks)
	set(limits, "min_interval", l.MinInterval)
	set(org, "allow_private", l.AllowPrivate)
	return nil
}

func duration(what, s string, least time.Duration) error {
	if d, err := time.ParseDuration(s); s != "" && (err != nil || d < least) {
		return fmt.Errorf("%s must be a time such as 30s, and at least %s", what, least)
	}
	return nil
}

func (d *DestinationEdit) make(org *yaml.Node, o *Org) error {
	i := slices.IndexFunc(o.Destinations, func(x *Destination) bool { return x.Name == d.Name })
	list := sub(org, "destinations", yaml.SequenceNode)
	if d.Remove {
		if i < 0 {
			return errors.New("no such destination")
		}
		list.Content = slices.Delete(list.Content, i, i+1)
		drop(org, "destinations")
		return nil
	}
	n := &yaml.Node{Kind: yaml.MappingNode}
	if i >= 0 {
		n = list.Content[i]
		n.Style = 0
	} else {
		list.Content = append(list.Content, n)
	}
	key := "url"
	switch d.Type {
	case DestPagerDuty:
		key = "routing_key"
	case DestTelegram:
		key = "bot_token"
	}
	if err := short("the name", d.Name); err != nil {
		return err
	}
	if d.Value == nil && field(n, key) == nil {
		return errors.New("the address, key or token is missing")
	}
	set(n, "name", d.Name)
	set(n, "type", d.Type)
	for _, other := range []string{"url", "routing_key", "bot_token"} {
		if other != key {
			set(n, other, "")
		}
	}
	set(n, "region", d.Region)
	set(n, "chat_id", strings.TrimSpace(d.Chat))
	if d.Value != nil {
		set(n, key, strings.TrimSpace(*d.Value))
	}
	return nil
}

func findCheck(o *Org, id, rev string) (int, error) {
	i := slices.IndexFunc(o.Checks, func(c *Check) bool { return c.ID == id })
	if i < 0 {
		return 0, errors.New("no such check")
	}
	if o.Checks[i].Rev != rev {
		return 0, ErrChanged
	}
	return i, nil
}

func (f *CheckForm) make(org *yaml.Node, o *Org) error {
	list := sub(org, "checks", yaml.SequenceNode)
	n := &yaml.Node{Kind: yaml.MappingNode}
	if f.ID == "" {
		list.Content = append(list.Content, n)
	} else {
		i, err := findCheck(o, f.ID, f.Rev)
		if err != nil {
			return err
		}
		n = list.Content[i]
		n.Style = 0
	}
	if err := errors.Join(duration("the interval", f.Interval, time.Millisecond), duration("the timeout", f.Timeout, time.Millisecond),
		duration("the maximum response time", f.MaxResponseTime, time.Millisecond)); err != nil {
		return err
	}
	if err := errors.Join(short("the name", f.Name), easy(f.BodyMatches)); err != nil {
		return err
	}
	status := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
	for _, s := range strings.FieldsFunc(f.Status, func(r rune) bool { return r == ',' || r == ' ' }) {
		if err := new(StatusRange).UnmarshalText([]byte(s)); err != nil {
			return err
		}
		status.Content = append(status.Content, plainValue(s))
	}

	set(n, "name", strings.TrimSpace(f.Name))
	if f.ID != "" && slug(strings.TrimSpace(f.Name)) != f.ID {
		set(n, "id", f.ID) // its history is stored under this
	}
	http := f.Type == TypeHTTP
	set(n, "type", when(!http || field(n, "type") != nil, f.Type))
	set(n, map[bool]string{true: "url", false: "address"}[http], strings.TrimSpace(f.Target))
	set(n, map[bool]string{true: "address", false: "url"}[http], "")
	set(n, "tags", f.Tags)
	set(n, "interval", f.Interval)
	set(n, "timeout", f.Timeout)
	set(n, "retries", when(f.Retries != nil, f.Retries))
	set(n, "paused", when(f.Paused, true))
	set(n, "alerts", f.Alerts)

	if !http {
		set(n, "request", "")
	} else if err := f.makeRequest(n); err != nil {
		return err
	}
	expect := sub(n, "expect", yaml.MappingNode)
	set(expect, "max_response_time", f.MaxResponseTime)
	for _, key := range []string{"status", "headers", "body_contains", "body_matches", "json", "reply_contains", "reply_contains_hex"} {
		if !http || strings.HasPrefix(key, "reply") {
			set(expect, key, "")
		}
	}
	if http {
		set(expect, "status", status)
		set(expect, "headers", pairs(f.ExpectHeaders, scalarNode))
		set(expect, "body_contains", f.BodyContains)
		set(expect, "body_matches", f.BodyMatches)
		set(expect, "json", pairs(f.JSON, plainValue))
	}
	exchange := f.Type == TypeTCP || f.Type == TypeUDP
	if exchange {
		set(expect, map[bool]string{true: "reply_contains_hex", false: "reply_contains"}[f.ReplyHex], f.Reply)
	}
	drop(n, "expect")
	f.Send.make(n, "send", exchange && !f.SendHex, field(n, "send") != nil)
	f.Send.make(n, "send_hex", exchange && f.SendHex, field(n, "send_hex") != nil)

	cert := sub(n, "certificate", yaml.MappingNode)
	set(cert, "warn_days", when(f.WarnDays != nil, f.WarnDays))
	set(cert, "server_name", f.ServerName)
	drop(n, "certificate")
	return nil
}

func (f *CheckForm) makeRequest(n *yaml.Node) error {
	r := sub(n, "request", yaml.MappingNode)
	set(r, "method", strings.ToUpper(f.Method))
	old := field(r, "headers")
	headers := &yaml.Node{Kind: yaml.MappingNode}
	for _, h := range f.Headers {
		name := strings.TrimSpace(h.Name)
		value := field(old, name)
		if h.Value != nil {
			value = scalarNode(*h.Value)
		}
		if name == "" || value == nil {
			return fmt.Errorf("the value of header %q is missing", name)
		}
		headers.Content = append(headers.Content, scalarNode(name), value)
	}
	set(r, "headers", headers)
	f.Body.make(r, "body", true, field(r, "body") != nil)
	f.BearerToken.make(r, "bearer_token", true, field(r, "bearer_token") != nil)
	auth := sub(r, "basic_auth", yaml.MappingNode)
	f.Username.make(auth, "username", true, field(auth, "username") != nil)
	f.Password.make(auth, "password", true, field(auth, "password") != nil)
	drop(r, "basic_auth")
	set(r, "follow_redirects", when(f.NoRedirects, false))
	drop(n, "request")
	return nil
}

// make writes a hidden value, or leaves the one that is there.
func (h Hidden) make(m *yaml.Node, name string, wanted, there bool) {
	switch {
	case wanted && h.Value != nil:
		set(m, name, *h.Value)
	case !wanted || !h.Set || !there:
		set(m, name, "")
	}
}

func pairs(list []Pair, value func(string) *yaml.Node) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode}
	for _, p := range list {
		if name := strings.TrimSpace(p.Name); name != "" {
			m.Content = append(m.Content, scalarNode(name), value(p.Value))
		}
	}
	return m
}

// plainValue reads numbers, true, false and null as such. A text that looks
// like one of them needs quotes, as in a file.
func plainValue(s string) *yaml.Node {
	var v any
	n := &yaml.Node{}
	if yaml.Unmarshal([]byte(s), &v) == nil {
		switch v.(type) {
		case string, bool, int, float64, nil:
			n.Encode(v)
			return n
		}
	}
	return scalarNode(s)
}

// Form returns the settings of a check for the dashboard. Hidden ones are only
// marked as set.
func Form(current []byte, org, id string) (*CheckForm, error) {
	doc, cfg, err := open(current)
	if err != nil {
		return nil, err
	}
	o := cfg.Org(org)
	if o == nil {
		return nil, errors.New("no such organization")
	}
	i := slices.IndexFunc(o.Checks, func(c *Check) bool { return c.ID == id })
	if i < 0 {
		return nil, errors.New("no such check")
	}
	n := field(field(doc.Content[0], "organizations").Content[slices.Index(cfg.Organizations, o)], "checks").Content[i]
	var c Check // without defaults
	if err := n.Decode(&c); err != nil {
		return nil, err
	}
	hidden := func(s string) Hidden { return Hidden{Set: s != ""} }
	text := func(d time.Duration) string {
		if d == 0 {
			return ""
		}
		return Short(d)
	}
	f := &CheckForm{ID: id, Rev: o.Checks[i].Rev, Name: c.Name, Type: o.Checks[i].Type, Target: c.Target(), Tags: c.Tags,
		Interval: text(c.Interval), Timeout: text(c.Timeout), Retries: c.Retries, Paused: c.Paused, Alerts: c.Alerts,
		MaxResponseTime: text(c.Expect.MaxResponseTime), Method: c.Request.Method, Body: hidden(c.Request.Body),
		BearerToken: hidden(c.Request.BearerToken), NoRedirects: c.Request.FollowRedirects != nil && !*c.Request.FollowRedirects,
		BodyContains: c.Expect.BodyContains, WarnDays: c.Certificate.WarnDays, ServerName: c.Certificate.ServerName,
		Send: hidden(c.Send + c.SendHex), SendHex: c.SendHex != "", Reply: c.Expect.ReplyContains + c.Expect.ReplyContainsHex, ReplyHex: c.Expect.ReplyContainsHex != ""}
	if f.Type == TypeHTTP {
		f.Target = c.URL
	}
	if a := c.Request.BasicAuth; a != nil {
		f.Username, f.Password = hidden(a.Username), hidden(a.Password)
	}
	if c.Expect.BodyMatches != nil {
		f.BodyMatches = c.Expect.BodyMatches.String()
	}
	for _, name := range sorted(c.Request.Headers) {
		f.Headers = append(f.Headers, Header{Name: name})
	}
	for _, name := range sorted(c.Expect.Headers) {
		f.ExpectHeaders = append(f.ExpectHeaders, Pair{name, c.Expect.Headers[name]})
	}
	for _, name := range sorted(c.Expect.JSON) {
		b, _ := yaml.Marshal(c.Expect.JSON[name])
		f.JSON = append(f.JSON, Pair{name, strings.TrimSuffix(string(b), "\n")})
	}
	if list := field(field(n, "expect"), "status"); list != nil {
		var status []string
		for _, s := range list.Content { // as it was written, such as 2xx
			status = append(status, s.Value)
		}
		f.Status = strings.Join(status, ", ")
	}
	for name, there := range map[string]bool{"client certificate": c.Request.ClientCertificate != nil, "certificate authority": c.Certificate.CA != "", "retry delay": c.RetryDelay != 0} {
		if there {
			f.Other = append(f.Other, name)
		}
	}
	slices.Sort(f.Other)
	return f, nil
}

// Short prints 90s as 1m30s and 60s as 1m, not as 1m0s.
func Short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Changes describes in words what is different between two configurations,
// without values, because these can be secrets.
func Changes(before, after []byte) []Change {
	a, b := tree(before), tree(after)
	var out []Change
	add := func(org, format string, args ...any) { out = append(out, Change{org, fmt.Sprintf(format, args...)}) }
	if !same(a["platform"], b["platform"]) {
		add(PlatformOrg, "changed where news about the nodes goes")
	}
	old, new := byName(a["organizations"], "id"), byName(b["organizations"], "id")
	for _, id := range union(old, new) {
		o, n := old[id], new[id]
		switch {
		case o == nil:
			add(id, "added the organization")
		case n == nil:
			add(id, "removed the organization")
			continue
		}
		compare := func(what string, x, y map[string]any, detail func(name string) string) {
			for _, name := range union(x, y) {
				switch {
				case x[name] == nil:
					add(id, "added %s %s", what, name)
				case y[name] == nil:
					add(id, "removed %s %s", what, name)
				case !same(x[name], y[name]):
					add(id, "changed %s %s%s", what, name, detail(name))
				}
			}
		}
		none := func(string) string { return "" }
		compare("secret", asMap(o["secrets"]), asMap(n["secrets"]), none)
		compare("destination", widen(byName(o["destinations"], "name")), widen(byName(n["destinations"], "name")), none)
		compare("alerts for tag", asMap(o["tag_alerts"]), asMap(n["tag_alerts"]), none)
		x, y := checksByID(o["checks"]), checksByID(n["checks"])
		compare("check", widen(x), widen(y), func(name string) string { return ": " + strings.Join(changedKeys(x[name], y[name]), ", ") })
		paused := func(m map[string]any) map[string]any {
			set := map[string]any{}
			list, _ := m["paused_tags"].([]any)
			for _, t := range list {
				set[fmt.Sprint(t)] = true
			}
			return set
		}
		was, is := paused(o), paused(n)
		for _, tag := range union(was, is) {
			if was[tag] == nil {
				add(id, "paused tag %s", tag)
			} else if is[tag] == nil {
				add(id, "resumed tag %s", tag)
			}
		}
		if o != nil {
			for key, what := range map[string]string{"name": "the name of the organization", "alerts": "the default alerts",
				"limits": "the limits", "allow_private": "the private networks that checks may reach"} {
				if !same(o[key], n[key]) {
					add(id, "changed %s", what)
				}
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Change) int { return strings.Compare(a.Org+"\n"+a.What, b.Org+"\n"+b.What) })
	return out
}

type Change struct{ Org, What string }

func tree(b []byte) (m map[string]any) {
	yaml.Unmarshal(b, &m) // an unreadable one is like an empty one
	return m
}

// same compares values, or nodes by their values.
func same(a, b any) bool {
	text := func(v any) string {
		if n, ok := v.(*yaml.Node); ok {
			v = nil
			n.Decode(&v)
		}
		b, _ := yaml.Marshal(v)
		return string(b)
	}
	return text(a) == text(b)
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func byName(v any, key string) map[string]map[string]any {
	return index(v, func(m map[string]any) string { s, _ := m[key].(string); return s })
}

func checksByID(v any) map[string]map[string]any {
	return index(v, func(m map[string]any) string {
		if id, ok := m["id"].(string); ok {
			return id
		}
		name, _ := m["name"].(string)
		return slug(name)
	})
}

func index(v any, name func(map[string]any) string) map[string]map[string]any {
	out := map[string]map[string]any{}
	list, _ := v.([]any)
	for i, e := range list {
		if m := asMap(e); m != nil {
			n := name(m)
			if n == "" {
				n = strconv.Itoa(i + 1)
			}
			out[n] = m
		}
	}
	return out
}

func widen(m map[string]map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func union[V any](a, b map[string]V) []string {
	all := map[string]bool{}
	for k := range a {
		all[k] = true
	}
	for k := range b {
		all[k] = true
	}
	return sorted(all)
}

func changedKeys(a, b map[string]any) (out []string) {
	for _, k := range union(a, b) {
		x, y := asMap(a[k]), asMap(b[k])
		_, was := a[k]
		_, is := b[k]
		switch {
		case was == is && same(a[k], b[k]):
		case x != nil && y != nil:
			for _, inner := range changedKeys(x, y) {
				out = append(out, k+"."+inner)
			}
		default:
			out = append(out, k)
		}
	}
	return out
}

// Draft returns the check that a form describes, as it would be after saving.
func (f *CheckForm) Draft(current []byte, org string) (*Org, *Check, error) {
	d := *f
	if d.ID == "" && strings.TrimSpace(d.Name) == "" {
		d.Name = "New check" // the name can come later
	}
	b, err := (&Edit{Org: org, Check: &d}).Make(current)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := Parse(b)
	if err != nil {
		return nil, nil, err
	}
	o := cfg.Org(org)
	if d.ID == "" {
		return o, o.Checks[len(o.Checks)-1], nil
	}
	return o, o.Checks[slices.IndexFunc(o.Checks, func(c *Check) bool { return c.ID == d.ID })], nil
}
