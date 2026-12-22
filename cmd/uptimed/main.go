// Command uptimed checks sites and certificates and alerts when they fail.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"uptimed/internal/config"
	"uptimed/internal/monitor"
	"uptimed/internal/notify"
	"uptimed/internal/probe"
	"uptimed/internal/store"
)

const usage = `Usage: uptimed <command> [-config uptimed.yaml]

  run              run all checks and send alerts
  validate         check the configuration file
  test ORG/CHECK   run one check now and show the result, without alerting
  status           show the state and response times of all checks
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	path := flags.String("config", "uptimed.yaml", "")
	flags.Parse(os.Args[2:])

	commands := map[string]func(*config.Config, []string) error{
		"run": run, "validate": validate, "test": test, "status": status,
	}
	command, ok := commands[os.Args[1]]
	if !ok {
		flags.Usage()
		os.Exit(2)
	}
	cfg, err := config.Load(*path)
	if err == nil {
		err = command(cfg, flags.Args())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "uptimed:", err)
		os.Exit(1)
	}
}

func run(cfg *config.Config, _ []string) error {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(80 << 20)
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	// Two processes on the same data would both send alerts.
	lock, err := os.OpenFile(filepath.Join(cfg.DataDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("another uptimed is already using %s", cfg.DataDir)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sender := notify.New(cfg, st)
	sendCtx, stopSending := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { sender.Run(sendCtx) })
	slog.Info("started", "node", cfg.Node, "data", cfg.DataDir)
	err = monitor.New(cfg, st, sender).Run(ctx)
	stopSending()
	wg.Wait() // let messages being sent finish, so they are not repeated on restart
	slog.Info("stopped")
	return err
}

func validate(cfg *config.Config, _ []string) error {
	checks := 0
	for _, o := range cfg.Organizations {
		checks += len(o.Checks)
	}
	fmt.Printf("configuration is valid: %d organizations, %d checks\n", len(cfg.Organizations), checks)
	return nil
}

func test(cfg *config.Config, args []string) error {
	if len(args) != 1 {
		return errors.New("test needs one ORG/CHECK")
	}
	for _, o := range cfg.Organizations {
		for _, c := range o.Checks {
			if o.ID+"/"+c.ID != args[0] {
				continue
			}
			r := probe.New(c, o.AllowPrivate).Run(context.Background())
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
	return fmt.Errorf("no check named %s", args[0])
}

func status(cfg *config.Config, _ []string) error {
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "CHECK\tSTATE\tUPTIME 24H\tMEDIAN\t95TH PCT\tCERTIFICATE\tDETAIL")
	for _, o := range cfg.Organizations {
		for _, c := range o.Checks {
			s, err := st.Summary(o.ID, c.ID, time.Now().Add(-24*time.Hour))
			if err != nil {
				return err
			}
			state, uptime, cert := "up", "-", "-"
			if s.Failure != "" {
				state = s.Failure
			}
			if s.Last.IsZero() {
				state = "no data"
			}
			if o.PausedCheck(c) {
				state = "paused"
			}
			if s.Runs > 0 {
				uptime = fmt.Sprintf("%.2f%%", 100*float64(s.Good)/float64(s.Runs))
			}
			if !s.CertExpires.IsZero() {
				cert = fmt.Sprintf("%d days", int(time.Until(s.CertExpires).Hours()/24))
			}
			fmt.Fprintf(w, "%s/%s\t%s\t%s\t%s\t%s\t%s\t%s\n", o.ID, c.ID, state, uptime,
				s.Median.Round(time.Millisecond), s.P95.Round(time.Millisecond), cert, s.Error)
		}
	}
	return w.Flush()
}
