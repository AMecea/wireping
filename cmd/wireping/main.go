// Command wireping checks sites and certificates and alerts when they fail. Any
// number of nodes can work together as one.
package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"wireping/internal/assistant"
	"wireping/internal/cluster"
	"wireping/internal/config"
	"wireping/internal/dashboard"
	"wireping/internal/mesh"
	"wireping/internal/password"
	"wireping/internal/probe"
	"wireping/internal/state"
)

const usage = `Usage: wireping <command> [flags]

A single node:
  run -config FILE           run all checks and send alerts
  init -name NAME            the same as a service: then use run and apply

A cluster:
  init -name NAME -public HOST       create a cluster with this node as its first
  token                              create a one-time token for a new node
  join URL TOKEN -name NAME          make this machine a node of a cluster
  run                                run this node
  net                                run the private network, as a user of its own
  apply -config FILE                 give all nodes a new configuration
  config                             print the current one, without secrets
  node remove NAME                   remove a node
  node rotate-key NAME               give a node a new network key
  mode cluster -public HOST          turn a running single node into a cluster

People who use the dashboard:
  user add NAME -platform                    add an admin of everything
  user add NAME -org ORG -role ROLE          add a viewer or admin of ORG
  user grant NAME -org ORG -role ROLE        let somebody into another ORG as well
  user revoke NAME -org ORG                  and out again
  user password NAME                         set a new password
  user disable|enable|remove NAME
  user list

AI assistants:
  mcp -user NAME             serve one over standard input and output (Model
                             Context Protocol), with the rights of this account

Anywhere:
  status                     show nodes, checks and open problems
  validate -config FILE      check a configuration file
  test ORG/CHECK -config FILE        run one check now, without alerting
  version                    show the version

Flags:
  -data DIR      where this node keeps its data
  -public HOST   address others can reach this node at, if there is one
  -listen ADDR   where a public node accepts new nodes, default :443
  -socket FILE   connection to the private network process
  -port PORT     UDP port of the private network, default 51820
  -force         apply a file even if that undoes changes from the dashboard
  -dashboard ADDR       where run serves the dashboard on this machine, default
                        127.0.0.1:8080, or off
  -dashboard-url URL    https address of a reverse proxy for it on this machine
`

var version = "dev" // set when building a release

type options struct {
	config, data, name, public, listen, socket string
	dashboard, dashboardURL, org, role, user   string
	port                                       int
	platform, force                            bool
	args                                       []string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	commands := map[string]func(*options) error{
		"run": run, "net": network, "init": create, "join": join, "token": token, "apply": apply, "node": node, "mode": mode,
		"config": show, "user": users, "mcp": assist, "status": status, "validate": validate, "test": test,
		"version": func(*options) error { fmt.Println(version); return nil },
	}
	command, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(parse(os.Args[2:])); err != nil {
		fmt.Fprintln(os.Stderr, "wireping:", err)
		os.Exit(1)
	}
}

func parse(args []string) *options {
	o := &options{}
	f := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	f.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	f.StringVar(&o.config, "config", "", "")
	f.StringVar(&o.data, "data", os.Getenv("WIREPING_DATA"), "")
	f.StringVar(&o.name, "name", "", "")
	f.StringVar(&o.public, "public", "", "")
	f.StringVar(&o.listen, "listen", ":443", "")
	f.StringVar(&o.socket, "socket", "/run/wireping-net/net.sock", "")
	f.StringVar(&o.dashboard, "dashboard", cmp.Or(os.Getenv("WIREPING_DASHBOARD"), "127.0.0.1:8080"), "")
	f.StringVar(&o.dashboardURL, "dashboard-url", os.Getenv("WIREPING_DASHBOARD_URL"), "")
	f.StringVar(&o.org, "org", "", "")
	f.StringVar(&o.role, "role", "", "")
	f.StringVar(&o.user, "user", "", "")
	f.BoolVar(&o.platform, "platform", false, "")
	f.BoolVar(&o.force, "force", false, "")
	f.IntVar(&o.port, "port", mesh.DefaultUDPPort, "")
	for f.Parse(args); f.NArg() > 0; f.Parse(args) { // flags may come after other arguments
		o.args = append(o.args, f.Arg(0))
		args = f.Args()[1:]
	}
	return o
}

// use picks the data directory. Root becomes the directory's owner, so that
// files get the right owner and nothing runs with more rights than it needs.
func (o *options) use() error {
	if o.data == "" {
		o.data = "data"
		if _, err := os.Stat("/var/lib/wireping"); err == nil {
			o.data = "/var/lib/wireping"
		}
	}
	info, err := os.Stat(o.data)
	if err != nil || os.Geteuid() != 0 {
		return nil
	}
	owner := info.Sys().(*syscall.Stat_t)
	if owner.Uid == 0 {
		return nil
	}
	var groups []int
	if u, err := user.LookupId(fmt.Sprint(owner.Uid)); err == nil {
		ids, _ := u.GroupIds()
		for _, id := range ids {
			if g, err := strconv.Atoi(id); err == nil {
				groups = append(groups, g)
			}
		}
	}
	return errors.Join(syscall.Setgroups(groups), syscall.Setgid(int(owner.Gid)), syscall.Setuid(int(owner.Uid)))
}

func (o *options) where() cluster.Public {
	if o.public == "" {
		return cluster.Public{}
	}
	return cluster.Public{Host: o.public, Listen: o.listen}
}

func (o *options) load() (*config.Config, []byte, error) {
	if o.config == "" {
		o.config = "wireping.yaml"
	}
	return config.Load(o.config)
}

func interrupted() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func limitMemory(mb int64) {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(mb << 20)
	}
}

func run(o *options) error {
	limitMemory(50) // with the program itself and the private network, a machine needs less than 100 MB
	web := dashboard.Options{Address: o.dashboard, External: o.dashboardURL, Version: version}
	if o.dashboard != "off" {
		if err := web.Check(); err != nil {
			return err
		}
	}
	var yaml []byte
	name := "master"
	if o.config != "" {
		cfg, b, err := o.load()
		if err != nil {
			return err
		}
		yaml, name = b, cfg.Node
		if o.data == "" {
			o.data = cfg.DataDir
		}
	}
	if err := o.use(); err != nil {
		return err
	}
	if !cluster.Exists(o.data) {
		if yaml == nil {
			return fmt.Errorf("%s has no node yet: use init or join first, or -config for a single node", o.data)
		}
		if err := cluster.Init(o.data, name, cluster.NetworkSingle, cluster.Public{}); err != nil {
			return err
		}
	}
	id, err := cluster.ReadIdentity(o.data)
	if err != nil {
		return err
	}
	opt := cluster.Options{Dir: o.data, Version: version, Timing: cluster.DefaultTiming()}
	if id.Network == cluster.NetworkSingle {
		opt.Timing.Election, opt.Timing.Lease = 500*time.Millisecond, 500*time.Millisecond // nobody else to wait for
	} else {
		opt.Network = mesh.Client{Socket: o.socket}
		if yaml != nil {
			slog.Warn("ignoring -config, because this node is in a cluster: use wireping apply")
			yaml = nil
		}
	}
	n, err := cluster.Open(opt)
	if err != nil {
		return err
	}
	ctx, stop := interrupted()
	defer stop()
	go func() {
		if err := n.Admin(ctx, dashboard.Local(n, version)); err != nil {
			slog.Error("the command line cannot connect to this node", "error", err)
		}
	}()
	if yaml != nil {
		go func() {
			wait, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			err := n.Apply(wait, yaml)
			if errors.Is(err, cluster.ErrEdited) {
				slog.Warn("not using -config, because the configuration was changed in the dashboard since; wireping config prints the current one", "file", o.config)
			} else if err != nil && ctx.Err() == nil {
				slog.Error("cannot use the configuration", "error", err)
			}
		}()
	}
	pages, closePages := context.WithCancel(ctx)
	defer closePages()
	if o.dashboard != "off" {
		go dashboard.Serve(pages, n, web)
	}
	err = n.Run(ctx)
	closePages()
	switch {
	case errors.Is(err, cluster.ErrRemoved):
		// Ending would only make systemd start it again.
		slog.Error("this node was removed from the cluster and does nothing now; to use this machine again, delete the data directory and join", "data", o.data)
		<-ctx.Done()
		return nil
	case !errors.Is(err, cluster.ErrRestart):
		return err
	}
	slog.Info("this node is now a cluster of one, start it again to continue")
	return nil
}

func network(o *options) error {
	limitMemory(40)
	if o.data == "" {
		o.data = "/var/lib/wireping-net"
	}
	ctx, stop := interrupted()
	defer stop()
	return mesh.Run(ctx, o.data, o.socket, o.port, mesh.Restrict)
}

func hostname() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	return h
}

func create(o *options) error {
	if o.name == "" {
		o.name = hostname()
	}
	network, what := cluster.NetworkWireGuard, "a cluster with node "+o.name
	if o.public == "" {
		network, what = cluster.NetworkSingle, "the single node "+o.name+"; for a cluster, continue with: wireping mode cluster -public HOST"
	}
	if err := o.use(); err != nil {
		return err
	}
	if err := cluster.Init(o.data, o.name, network, o.where()); err != nil {
		return err
	}
	fmt.Println("created " + what)
	return nil
}

func join(o *options) error {
	if len(o.args) != 2 {
		return errors.New("join needs the address and token that wireping token shows")
	}
	if o.name == "" {
		o.name = hostname()
	}
	if err := o.use(); err != nil {
		return err
	}
	ctx, stop := interrupted()
	defer stop()
	if err := cluster.Join(ctx, o.data, o.args[0], o.args[1], o.name, version, mesh.Client{Socket: o.socket}, o.where()); err != nil {
		return err
	}
	fmt.Printf("joined the cluster as node %s\n", o.name)
	return nil
}

func token(o *options) error {
	if err := o.use(); err != nil {
		return err
	}
	var command string
	if err := cluster.Call(o.data, "/token", struct{}{}, &command); err != nil {
		return err
	}
	fmt.Println("Run this on the new machine within an hour. It works once:")
	fmt.Println()
	fmt.Println("  " + command)
	return nil
}

func apply(o *options) error {
	cfg, yaml, err := o.load() // as root, because the file may only be readable by root
	if err != nil {
		return err
	}
	if err := o.use(); err != nil {
		return err
	}
	path := "/apply"
	if o.force {
		path = "/apply/force"
	}
	if err := cluster.Call(o.data, path, yaml, nil); err != nil {
		return err
	}
	fmt.Println("saved:", count(cfg))
	return nil
}

// show prints a file for apply that has all changes from the dashboard.
func show(o *options) error {
	if err := o.use(); err != nil {
		return err
	}
	var yaml []byte
	if err := cluster.Call(o.data, "/config", struct{}{}, &yaml); err != nil {
		return err
	}
	_, err := os.Stdout.Write(yaml)
	return err
}

func users(o *options) error {
	what := ""
	if len(o.args) > 0 {
		what = o.args[0]
	}
	if known := []string{"add", "grant", "revoke", "password", "disable", "enable", "remove"}; what == "list" && len(o.args) == 1 {
		return listUsers(o)
	} else if len(o.args) != 2 || !slices.Contains(known, what) {
		return errors.New("use: wireping user add|grant|revoke|password|disable|enable|remove NAME, or wireping user list")
	}
	r := cluster.UserRequest{Name: o.args[1], Org: o.org, Role: state.Role(o.role)}
	if what == "add" {
		if o.platform == (o.org != "") {
			return errors.New("say what the user may see: -platform for everything, or -org ORG with -role viewer or -role admin")
		}
		if o.platform {
			r.Org = config.PlatformOrg
		}
	}
	if (what == "grant" || what == "revoke") && (o.platform || o.org == "" || (o.role == "") != (what == "revoke")) {
		return errors.New("use: wireping user grant NAME -org ORG -role viewer, or -role admin, or wireping user revoke NAME -org ORG")
	}
	if err := o.use(); err != nil {
		return err
	}
	if what == "add" || what == "password" {
		var err error
		if r.Password, err = newPassword(); err != nil {
			return err
		}
	}
	if err := cluster.Call(o.data, "/user/"+what, r, nil); err != nil {
		return err
	}
	fmt.Println(map[string]string{"add": "added", "grant": "gave access to", "revoke": "took access from", "password": "set a new password for", "disable": "disabled", "enable": "enabled", "remove": "removed"}[what], r.Name)
	return nil
}

// newPassword asks for one, or reads a line if the input is no terminal. It is
// never an argument, because other users of the machine can see those.
func newPassword() (string, error) {
	in := int(os.Stdin.Fd())
	if !term.IsTerminal(in) {
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, 4096)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	ask := func(what string) (string, error) {
		fmt.Fprint(os.Stderr, what)
		b, err := term.ReadPassword(in)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	first, err := ask(fmt.Sprintf("New password, at least %d characters: ", password.Least))
	if err != nil {
		return "", err
	}
	if err := password.Check(first); err != nil {
		return "", err
	}
	second, err := ask("The same again: ")
	if err == nil && first != second {
		err = errors.New("these are two different passwords")
	}
	return first, err
}

// assist serves an AI assistant. Standard output belongs to the protocol.
func assist(o *options) error {
	if o.user == "" || len(o.args) > 0 {
		return errors.New("use: wireping mcp -user NAME, with an account that was made for the assistant")
	}
	limitMemory(40)
	if err := o.use(); err != nil {
		return err
	}
	ctx, stop := interrupted()
	defer stop()
	return assistant.Run(ctx, &assistant.Client{HTTP: cluster.Client(o.data, time.Minute), User: o.user}, version)
}

func listUsers(o *options) error {
	if err := o.use(); err != nil {
		return err
	}
	var all []cluster.UserInfo
	if err := cluster.Call(o.data, "/user/list", struct{}{}, &all); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "USER\tSTATE\tMAY SEE")
	for _, u := range all {
		state := "active"
		if u.Disabled {
			state = "disabled"
		}
		var orgs []string
		if u.Platform {
			orgs = append(orgs, "everything, as platform admin")
		}
		for org, m := range u.Orgs {
			orgs = append(orgs, fmt.Sprintf("%s (%s%s)", org, m.Role, map[bool]string{true: ", disabled"}[m.Disabled]))
		}
		slices.Sort(orgs)
		fmt.Fprintf(w, "%s\t%s\t%s\n", u.Name, state, strings.Join(orgs, ", "))
	}
	return w.Flush()
}

func node(o *options) error {
	paths := map[string]string{"remove": "/remove", "rotate-key": "/rotate"}
	if len(o.args) != 2 || paths[o.args[0]] == "" {
		return errors.New("use: wireping node remove NAME, or wireping node rotate-key NAME")
	}
	if err := o.use(); err != nil {
		return err
	}
	if err := cluster.Call(o.data, paths[o.args[0]], o.args[1], nil); err != nil {
		return err
	}
	if o.args[0] == "remove" {
		fmt.Printf("removed %s; if it may have been hacked, also change the webhooks and secrets in the configuration, because it knew them\n", o.args[1])
	} else {
		fmt.Printf("%s will change its key within a few seconds\n", o.args[1])
	}
	return nil
}

func mode(o *options) error {
	if len(o.args) != 1 || o.args[0] != "cluster" || o.public == "" {
		return errors.New("use: wireping mode cluster -public HOST")
	}
	if err := o.use(); err != nil {
		return err
	}
	if _, err := (mesh.Client{Socket: o.socket}).Keys(); err != nil {
		return err
	}
	if err := cluster.Call(o.data, "/public", o.where(), nil); err != nil {
		return err
	}
	fmt.Println("this node is now a cluster of one and restarts; add nodes with wireping token")
	return nil
}

func count(cfg *config.Config) string {
	checks := 0
	for _, o := range cfg.Organizations {
		checks += len(o.Checks)
	}
	return fmt.Sprintf("%d organizations, %d checks", len(cfg.Organizations), checks)
}

func validate(o *options) error {
	cfg, _, err := o.load()
	if err == nil {
		fmt.Println("configuration is valid:", count(cfg))
	}
	return err
}

func test(o *options) error {
	if len(o.args) != 1 {
		return errors.New("test needs one ORG/CHECK")
	}
	cfg, _, err := o.load()
	if err != nil {
		return err
	}
	for _, org := range cfg.Organizations {
		for _, c := range org.Checks {
			if org.ID+"/"+c.ID != o.args[0] {
				continue
			}
			r := probe.New(c, org.AllowPrivate, org.Hides().Clean).Run(context.Background())
			ms := func(d time.Duration) string { return d.Round(100 * time.Microsecond).String() }
			t := r.Timing
			fmt.Printf("%s\n  DNS %s, connect %s, TLS %s, wait %s, download %s, total %s\n",
				c.Target(), ms(t.DNS), ms(t.Connect), ms(t.TLS), ms(t.Wait), ms(t.Download), ms(t.Total))
			if r.Status != 0 {
				fmt.Printf("  status %d\n", r.Status)
			}
			if r.Cert != nil {
				fmt.Printf("  certificate from %s, expires %s\n", r.Cert.Issuer, r.Cert.NotAfter.UTC().Format("2 January 2006"))
			}
			if r.Failure != probe.OK {
				return errors.New(r.Error)
			}
			fmt.Println("  passed" + map[bool]string{true: ", but slower than the limit"}[r.Slow])
			return nil
		}
	}
	return fmt.Errorf("no check named %s", o.args[0])
}

func status(o *options) error {
	if o.data == "" && o.config != "" {
		if cfg, _, err := o.load(); err == nil {
			o.data = cfg.DataDir
		}
	}
	if err := o.use(); err != nil {
		return err
	}
	var s cluster.Status
	if err := cluster.Call(filepath.Clean(o.data), "/status", struct{}{}, &s); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if s.Network != cluster.NetworkSingle {
		if s.Leader == "" {
			fmt.Fprintln(w, "No leader: more than half of the voting nodes must be online to alert or accept changes.")
		}
		fmt.Fprintln(w, "NODE\tROLE\tSTATE\tADDRESS\tLINK FROM "+s.Node+"\tVERSION")
		for _, n := range s.Nodes {
			role, state, link := "standby", "online", "relayed"
			if n.Voter {
				role = "voter"
			}
			if n.Name == s.Leader {
				role = "leader"
			}
			if s.Leader == "" {
				role, state = "?", "?"
			} else if !n.Online {
				state, link = "offline for "+n.Silent.Round(time.Second).String(), "-"
			}
			if n.Name == s.Node {
				link = "this node"
			} else if n.Direct {
				link = "direct"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", n.Name, role, state, n.IP, link, n.Running)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "CHECK\tSTATE\tUPTIME 24H\tMEDIAN\t95TH PCT\tCERTIFICATE\tDETAIL")
	for _, c := range s.Checks {
		state, uptime, cert, detail := "up", "-", "-", c.Error
		if c.Failure == string(probe.Unable) {
			state = "cannot check"
		} else if c.Failure != "" {
			state = "failing here"
		}
		if c.Last.IsZero() {
			state = "no data"
		}
		if len(c.Problems) > 0 {
			state, detail = "ALERT", strings.Join(c.Problems, "; ")
		}
		if c.Paused {
			state = "paused"
		}
		if c.Runs > 0 {
			uptime = fmt.Sprintf("%.2f%%", 100*float64(c.Good)/float64(c.Runs))
		}
		if !c.CertExpires.IsZero() {
			cert = fmt.Sprintf("%d days", int(time.Until(c.CertExpires).Hours()/24))
		}
		fmt.Fprintf(w, "%s/%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.Org, c.ID, state, uptime,
			c.Median.Round(time.Millisecond), c.P95.Round(time.Millisecond), cert, detail)
	}
	if s.Waiting > 0 {
		fmt.Fprintf(w, "\n%d messages are waiting to be delivered\n", s.Waiting)
	}
	return w.Flush()
}
