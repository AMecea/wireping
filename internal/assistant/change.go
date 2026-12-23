package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"wireping/internal/config"
)

// Settings are those of a check that an assistant can change. Secrets, headers,
// bodies, alert destinations and people are left to the dashboard.
type Settings struct {
	Name     *string   `json:"name,omitempty"`
	Type     *string   `json:"type,omitempty" jsonschema:"http (the default), tcp, tls, icmp or udp"`
	Target   *string   `json:"target,omitempty" jsonschema:"a URL for http, a host for icmp, host:port for the others"`
	Tags     *[]string `json:"tags,omitempty" jsonschema:"replaces all tags, such as prod or team:web"`
	Interval *string   `json:"interval,omitempty" jsonschema:"such as 30s or 5m, 1m if left out"`
	Timeout  *string   `json:"timeout,omitempty" jsonschema:"such as 10s"`
	Retries  *int      `json:"retries,omitempty" jsonschema:"how often a node repeats a failed run before it counts"`
	Slow     *string   `json:"slow_above,omitempty" jsonschema:"response time that opens an incident, such as 800ms"`
	Paused   *bool     `json:"paused,omitempty"`
	Alerts   *[]string `json:"alerts,omitempty" jsonschema:"names of alert destinations, replaces the usual ones"`
	Method   *string   `json:"method,omitempty" jsonschema:"for http, GET if left out"`
	Status   *string   `json:"expect_status,omitempty" jsonschema:"for http, such as 200, 3xx"`
	Contains *string   `json:"expect_body_contains,omitempty" jsonschema:"for http"`
	Send     *string   `json:"send,omitempty" jsonschema:"text to send, for tcp and udp"`
	Reply    *string   `json:"expect_reply_contains,omitempty" jsonschema:"for tcp and udp, and udp needs it"`
	WarnDays *[]int    `json:"certificate_warn_days,omitempty" jsonschema:"days before the end of a certificate at which to alert"`
}

func put[T any](to *T, v *T) {
	if v != nil {
		*to = *v
	}
}

// apply changes a form. What an assistant reads can come from a hostile server,
// so it gets no way to send saved secrets somewhere else.
func (s *Settings) apply(f *config.CheckForm) error {
	if b, _ := json.Marshal(s); strings.Contains(string(b), "${") {
		return errors.New("${...} is only possible in the dashboard or a file, because it can stand for a secret")
	}
	if s.Send != nil {
		f.Send, f.SendHex = config.Hidden{Set: *s.Send != "", Value: s.Send}, false
	}
	moved := s.Target != nil && *s.Target != f.Target || s.Type != nil && *s.Type != f.Type
	if f.ID != "" && moved && hasSaved(f) {
		return errors.New("this check sends saved values, such as headers or a password, so only the dashboard can change its type and target")
	}
	put(&f.Name, s.Name)
	put(&f.Type, s.Type)
	put(&f.Target, s.Target)
	put(&f.Tags, s.Tags)
	put(&f.Interval, s.Interval)
	put(&f.Timeout, s.Timeout)
	if s.Retries != nil {
		f.Retries = s.Retries
	}
	put(&f.MaxResponseTime, s.Slow)
	put(&f.Paused, s.Paused)
	put(&f.Alerts, s.Alerts)
	put(&f.Method, s.Method)
	put(&f.Status, s.Status)
	put(&f.BodyContains, s.Contains)
	if s.Reply != nil {
		f.Reply, f.ReplyHex = *s.Reply, false
	}
	put(&f.WarnDays, s.WarnDays)
	return nil
}

// hasSaved tells whether the nodes send something with a check that the
// dashboard hides.
func hasSaved(f *config.CheckForm) bool {
	for _, h := range []config.Hidden{f.Body, f.Username, f.Password, f.BearerToken, f.Send} {
		if h.Set && h.Value == nil {
			return true
		}
	}
	return len(f.Headers) > 0 || strings.Contains(f.Target, "${")
}

func (c *Client) changing(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "test_check", Annotations: &mcp.ToolAnnotations{Title: "Test a check", ReadOnlyHint: true, OpenWorldHint: yes()},
		Description: "Runs a check once from every node, without saving it or alerting anyone: a new one, or a saved one, also with changed settings. Admins only."}, c.test)
	mcp.AddTool(s, &mcp.Tool{Name: "save_check", Annotations: &mcp.ToolAnnotations{Title: "Save a check", DestructiveHint: yes(), OpenWorldHint: yes()},
		Description: "Adds a check, or changes the given settings of a saved one, and all nodes use it at once. Try it with test_check first. Admins only."}, c.save)
	mcp.AddTool(s, &mcp.Tool{Name: "remove_check", Annotations: &mcp.ToolAnnotations{Title: "Remove a check", DestructiveHint: yes(), OpenWorldHint: no()},
		Description: "Deletes a check. To stop it for a while, use save_check with paused instead. Admins only."}, c.remove)
}

type ChangeCheck struct {
	inOrg
	Check string `json:"check,omitempty" jsonschema:"ID of a saved check, left out for a new one"`
	Settings
}

// form returns the settings of a saved check with the changes, or of a new one.
func (c *Client) form(ctx context.Context, in ChangeCheck) (*config.CheckForm, error) {
	f := &config.CheckForm{Type: config.TypeHTTP}
	if in.Check != "" {
		path, err := c.in(ctx, in.Organization, "checks", in.Check, "form")
		if err != nil {
			return nil, err
		}
		if err := c.call(ctx, "GET", path, nil, f); err != nil {
			return nil, err
		}
	}
	return f, in.apply(f)
}

type TestResult struct {
	Result
	Missing string `json:"not_run,omitempty" jsonschema:"why this node did not run it"`
	Slow    bool   `json:"slow,omitempty"`
	Issuer  string `json:"certificate_issuer,omitempty"`
	Expires string `json:"certificate_expires,omitempty"`
}

type TestResults struct {
	Results []TestResult `json:"results"`
}

func (c *Client) test(ctx context.Context, _ *mcp.CallToolRequest, in ChangeCheck) (*mcp.CallToolResult, *TestResults, error) {
	f, err := c.form(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	path, err := c.in(ctx, in.Organization, "test")
	if err != nil {
		return nil, nil, err
	}
	var got struct {
		Results []struct {
			Node, Missing, Refused string
			Run                    *runData
			Slow                   bool
			Certificate            *struct {
				Issuer  string
				Expires int64
			}
		}
	}
	if err := c.call(ctx, "POST", path, f, &got); err != nil {
		return nil, nil, err
	}
	out := &TestResults{Results: []TestResult{}}
	for _, g := range got.Results {
		r := TestResult{Result: Result{Node: g.Node}, Missing: g.Missing + g.Refused, Slow: g.Slow}
		if g.Run != nil {
			r.Result = *g.Run.result(g.Node)
		}
		if g.Certificate != nil {
			r.Issuer, r.Expires = g.Certificate.Issuer, when(g.Certificate.Expires)
		}
		out.Results = append(out.Results, r)
	}
	return nil, out, nil
}

type Done struct {
	Done string `json:"done"`
}

func (c *Client) edit(ctx context.Context, org string, e config.Edit) error {
	path, err := c.in(ctx, org, "edit")
	if err != nil {
		return err
	}
	return c.call(ctx, "POST", path, e, nil)
}

func (c *Client) save(ctx context.Context, _ *mcp.CallToolRequest, in ChangeCheck) (*mcp.CallToolResult, Done, error) {
	f, err := c.form(ctx, in)
	if err != nil {
		return nil, Done{}, err
	}
	if err := c.edit(ctx, in.Organization, config.Edit{Check: f}); err != nil {
		return nil, Done{}, err
	}
	if in.Check == "" {
		return nil, Done{fmt.Sprintf("added the check %q", f.Name)}, nil
	}
	return nil, Done{fmt.Sprintf("changed the check %q", f.Name)}, nil
}

type RemoveCheck struct {
	inOrg
	Check string `json:"check" jsonschema:"ID of the check, from list_checks"`
}

func (c *Client) remove(ctx context.Context, _ *mcp.CallToolRequest, in RemoveCheck) (*mcp.CallToolResult, Done, error) {
	if in.Check == "" {
		return nil, Done{}, errors.New("say which check")
	}
	f, err := c.form(ctx, ChangeCheck{inOrg: in.inOrg, Check: in.Check})
	if err != nil {
		return nil, Done{}, err
	}
	if err := c.edit(ctx, in.Organization, config.Edit{RemoveCheck: &config.CheckRef{ID: f.ID, Rev: f.Rev}}); err != nil {
		return nil, Done{}, err
	}
	return nil, Done{fmt.Sprintf("removed the check %q", f.Name)}, nil
}
