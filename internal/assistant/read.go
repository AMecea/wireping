package assistant

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const mostEntries = 20 // of failures and incidents, so that an answer stays readable

// What the node sends, see internal/dashboard.
type (
	series struct {
		Runs, Good  int
		Median, P95 float64
		Points      [][]float64
	}
	checkData struct {
		series
		ID, Name, Type, Target string
		Tags                   []string
		State, Detail          string
		Since, Last            int64
		Seen, Of               int
		Problems               []struct {
			Kind, Reason string
			Since        int64
		}
		Certificate *struct {
			Expires int64
			Differs bool
		}
	}
	nodeData struct{ Name, Missing string }
	runData  struct {
		At             int64
		Failure, Error string
		Status         int
		Timing         Timing
	}
	incidentData struct {
		Check, Name, Kind, Reason string
		Opened, Resolved          int64
		Told                      []string
	}
)

// Numbers sum up the runs of a period.
type Numbers struct {
	Runs   int      `json:"runs"`
	Uptime *float64 `json:"uptime_percent,omitempty" jsonschema:"successful runs, missing if there were none"`
	Median float64  `json:"median_ms,omitempty" jsonschema:"of successful runs, missing if there were none"`
	P95    float64  `json:"p95_ms,omitempty" jsonschema:"95 percent of the successful runs were faster"`
}

func (s series) numbers() Numbers { return Numbers{s.Runs, uptime(s.Good, s.Runs), s.Median, s.P95} }

type Problem struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Since  string `json:"since"`
}

type Check struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Target      string    `json:"target"`
	Tags        []string  `json:"tags,omitempty"`
	State       string    `json:"state" jsonschema:"down, certificate (not valid), failing (for some nodes, or not yet for long enough to alert), slow, unable (the nodes cannot run it), unknown (no result yet), up or paused"`
	Detail      string    `json:"detail,omitempty"`
	Since       string    `json:"since,omitempty"`
	Seen        string    `json:"seen_by,omitempty" jsonschema:"how many nodes see the problem"`
	LastRun     string    `json:"last_run,omitempty"`
	Day         Numbers   `json:"last_24_hours"`
	Certificate string    `json:"certificate_expires,omitempty"`
	Problems    []Problem `json:"open_incidents,omitempty"`
}

func (d checkData) check() Check {
	c := Check{ID: d.ID, Name: d.Name, Type: d.Type, Target: d.Target, Tags: d.Tags, State: d.State, Detail: d.Detail, Since: when(d.Since), LastRun: when(d.Last), Day: d.numbers()}
	if d.Seen > 0 {
		c.Seen = fmt.Sprintf("%d of %d nodes", d.Seen, d.Of)
	}
	if d.Certificate != nil {
		c.Certificate = when(d.Certificate.Expires)
	}
	for _, p := range d.Problems {
		c.Problems = append(c.Problems, Problem{p.Kind, p.Reason, when(p.Since)})
	}
	return c
}

type Missing struct {
	Node   string `json:"node"`
	Reason string `json:"reason"`
}

func missing(nodes []nodeData) (out []Missing) {
	for _, n := range nodes {
		if n.Missing != "" {
			out = append(out, Missing{n.Name, n.Missing})
		}
	}
	return out
}

type Incident struct {
	Check    string   `json:"check"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Reason   string   `json:"reason"`
	Opened   string   `json:"opened"`
	Resolved string   `json:"resolved,omitempty" jsonschema:"missing while it is open"`
	Alerted  []string `json:"alerted,omitempty" jsonschema:"alert destinations that were told"`
}

func incidents(list []incidentData) []Incident {
	out := []Incident{}
	for _, i := range list {
		out = append(out, Incident{i.Check, i.Name, i.Kind, i.Reason, when(i.Opened), when(i.Resolved), i.Told})
	}
	return out
}

// Timing says where the time went, in milliseconds.
type Timing struct {
	DNS      float64 `json:"dns"`
	Connect  float64 `json:"connect"`
	TLS      float64 `json:"tls"`
	Wait     float64 `json:"wait"`
	Download float64 `json:"download"`
	Total    float64 `json:"total"`
}

type Result struct {
	Node   string  `json:"node,omitempty"`
	At     string  `json:"at"`
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Status int     `json:"http_status,omitempty"`
	Timing *Timing `json:"timing_ms,omitempty"`
}

func (r *runData) result(node string) *Result {
	if r == nil {
		return nil
	}
	return &Result{node, when(r.At), r.Failure == "", r.Error, r.Status, &r.Timing}
}

type inOrg struct {
	Organization string `json:"organization,omitempty" jsonschema:"ID of the organization, needed only if this account has several"`
}

func reads(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, OpenWorldHint: no()}
}

func (c *Client) reading(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "list_organizations", Annotations: reads("List organizations"),
		Description: "The organizations that this account can see, and its role in each."}, c.organizations)
	mcp.AddTool(s, &mcp.Tool{Name: "list_checks", Annotations: reads("List checks"),
		Description: "All checks of an organization: what they watch, whether it is up, and the uptime and response times of the last 24 hours, from all nodes together."}, c.checks)
	mcp.AddTool(s, &mcp.Tool{Name: "get_check", Annotations: reads("Look at a check"),
		Description: "One check in detail: results from each node, where the time of the last run went, recent failures and incidents, for a period of up to a year."}, c.check)
	mcp.AddTool(s, &mcp.Tool{Name: "list_incidents", Annotations: reads("List incidents"),
		Description: "Open incidents, and the latest resolved ones of the last 90 days."}, c.incidents)
	mcp.AddTool(s, &mcp.Tool{Name: "list_nodes", Annotations: reads("List nodes"),
		Description: "The machines that run the checks, whether they are online, and which one leads."}, c.nodes)
}

type Organizations struct {
	Account       string         `json:"account"`
	Organizations []organization `json:"organizations"`
}

func (c *Client) organizations(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, Organizations, error) {
	var who me
	err := c.call(ctx, "GET", "me", nil, &who)
	return nil, Organizations{who.Name, who.Organizations}, err
}

type ListChecks struct {
	inOrg
	Tag      string `json:"tag,omitempty" jsonschema:"only checks with this tag"`
	Problems bool   `json:"only_problems,omitempty" jsonschema:"only checks that are not up or paused, or have an open incident"`
}

type Checks struct {
	Checks  []Check   `json:"checks"`
	Missing []Missing `json:"nodes_without_answer,omitempty" jsonschema:"their results are not included"`
}

func (c *Client) checks(ctx context.Context, _ *mcp.CallToolRequest, in ListChecks) (*mcp.CallToolResult, Checks, error) {
	out := Checks{Checks: []Check{}}
	path, err := c.in(ctx, in.Organization, "overview")
	if err != nil {
		return nil, out, err
	}
	var got struct {
		Checks []checkData
		Nodes  []nodeData
	}
	if err := c.call(ctx, "GET", path, nil, &got); err != nil {
		return nil, out, err
	}
	for _, d := range got.Checks {
		well := (d.State == "up" || d.State == "paused") && len(d.Problems) == 0
		if in.Tag != "" && !slices.Contains(d.Tags, in.Tag) || in.Problems && well {
			continue
		}
		out.Checks = append(out.Checks, d.check())
	}
	out.Missing = missing(got.Nodes)
	return nil, out, nil
}

type GetCheck struct {
	inOrg
	Check   string `json:"check" jsonschema:"ID of the check, from list_checks"`
	Range   string `json:"range,omitempty" jsonschema:"24h (the default), 7d, 30d or 365d"`
	History bool   `json:"history,omitempty" jsonschema:"also return how the period went step by step, such as to find out since when it is slower"`
}

type NodeResults struct {
	Node    string   `json:"node"`
	Missing string   `json:"missing,omitempty" jsonschema:"why this node has no results"`
	Numbers *Numbers `json:"results,omitempty"`
	Last    *Result  `json:"last_run,omitempty"`
}

type Step struct {
	From string `json:"from"`
	Numbers
}

type CheckDetail struct {
	Check    Check         `json:"check"`
	Interval string        `json:"interval"`
	Timeout  string        `json:"timeout"`
	Retries  int           `json:"retries"`
	Slow     string        `json:"slow_above,omitempty"`
	Alerts   []string      `json:"alerts_go_to"`
	Range    string        `json:"range"`
	Period   Numbers       `json:"in_this_range"`
	Nodes    []NodeResults `json:"nodes"`
	Failures []Result      `json:"recent_failures"`
	Past     []Incident    `json:"incidents"`
	History  []Step        `json:"history,omitempty" jsonschema:"steps without any run are left out"`
}

func (c *Client) check(ctx context.Context, _ *mcp.CallToolRequest, in GetCheck) (*mcp.CallToolResult, *CheckDetail, error) {
	path, err := c.in(ctx, in.Organization, "checks", in.Check)
	if err != nil {
		return nil, nil, err
	}
	if in.Range == "" {
		in.Range = "24h"
	}
	var got struct {
		Check    checkData
		Settings struct {
			Interval, Timeout, Limit float64
			Retries                  int
			Alerts                   []string
		}
		From, Step int64
		All        series
		Nodes      []struct {
			nodeData
			series
			Last *runData
		}
		Failures []struct {
			Node string
			runData
		}
		Incidents []incidentData
	}
	if err := c.call(ctx, "GET", path+"?range="+url.QueryEscape(in.Range), nil, &got); err != nil {
		return nil, nil, err
	}
	set := got.Settings
	out := &CheckDetail{Check: got.Check.check(), Interval: lasting(set.Interval), Timeout: lasting(set.Timeout), Retries: set.Retries, Alerts: set.Alerts,
		Range: in.Range, Period: got.All.numbers(), Nodes: []NodeResults{}, Failures: []Result{}, Past: incidents(got.Incidents[:min(len(got.Incidents), mostEntries)])}
	if set.Limit > 0 {
		out.Slow = lasting(set.Limit)
	}
	for _, n := range got.Nodes {
		r := NodeResults{Node: n.Name, Missing: n.Missing}
		if n.Missing == "" {
			sum := n.numbers()
			r.Numbers, r.Last = &sum, n.Last.result("")
		}
		out.Nodes = append(out.Nodes, r)
	}
	for _, f := range got.Failures[:min(len(got.Failures), mostEntries)] {
		r := f.result(f.Node)
		r.Timing = nil
		out.Failures = append(out.Failures, *r)
	}
	if in.History {
		for i, p := range got.All.Points {
			if len(p) == 4 { // median, 95th percentile, runs and good runs
				out.History = append(out.History, Step{when(got.From + int64(i)*got.Step), Numbers{int(p[2]), uptime(int(p[3]), int(p[2])), p[0], p[1]}})
			}
		}
	}
	return nil, out, nil
}

type ListIncidents struct {
	inOrg
	Limit int `json:"limit,omitempty" jsonschema:"how many resolved ones, 20 if left out"`
}

type Incidents struct {
	Open     []Incident `json:"open"`
	Resolved []Incident `json:"resolved" jsonschema:"latest first"`
	More     bool       `json:"more" jsonschema:"whether there are more resolved ones"`
}

func (c *Client) incidents(ctx context.Context, _ *mcp.CallToolRequest, in ListIncidents) (*mcp.CallToolResult, *Incidents, error) {
	path, err := c.in(ctx, in.Organization, "incidents")
	if err != nil {
		return nil, nil, err
	}
	if in.Limit <= 0 {
		in.Limit = mostEntries
	}
	var got struct {
		Open, Closed []incidentData
		More         bool
	}
	if err := c.call(ctx, "GET", fmt.Sprintf("%s?limit=%d", path, in.Limit), nil, &got); err != nil {
		return nil, nil, err
	}
	return nil, &Incidents{incidents(got.Open), incidents(got.Closed), got.More}, nil
}

type Node struct {
	Name    string `json:"name"`
	Role    string `json:"role" jsonschema:"leader, voter or standby"`
	State   string `json:"state" jsonschema:"online, offline, or unknown while there is no leader"`
	Silent  string `json:"silent_for,omitempty"`
	Link    string `json:"link,omitempty" jsonschema:"direct, or relayed by another node"`
	Version string `json:"version"`
}

type Nodes struct {
	Nodes  []Node `json:"nodes"`
	Leader bool   `json:"has_leader" jsonschema:"without a leader, no alerts are sent and nothing can be changed"`
}

func (c *Client) nodes(ctx context.Context, _ *mcp.CallToolRequest, in inOrg) (*mcp.CallToolResult, *Nodes, error) {
	path, err := c.in(ctx, in.Organization, "nodes")
	if err != nil {
		return nil, nil, err
	}
	var got struct {
		Leader bool
		Nodes  []struct {
			Name, Role, Link, Version string
			Online, Known             bool
			Silent                    float64
		}
	}
	if err := c.call(ctx, "GET", path, nil, &got); err != nil {
		return nil, nil, err
	}
	out := &Nodes{Nodes: []Node{}, Leader: got.Leader}
	for _, n := range got.Nodes {
		v := Node{Name: n.Name, Role: n.Role, State: "unknown", Link: n.Link, Version: n.Version}
		if n.Online {
			v.State = "online"
		} else if n.Known {
			v.State, v.Silent = "offline", lasting(n.Silent)
		}
		out.Nodes = append(out.Nodes, v)
	}
	return nil, out, nil
}
