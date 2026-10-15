// Command sady runs agent workloads in hardened containers and reports
// anything that deviates from the containment policy it was given.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sloth/sady/internal/daemon/client"
	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/service"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/monitor"
	"github.com/sloth/sady/internal/report"
	"github.com/sloth/sady/internal/spec"
	"github.com/sloth/sady/internal/verify"
)

const usage = `sady - run agent workloads in hardened containers and audit their containment

usage:
  sady run       -f spec.yaml [flags]   start a container and supervise it
  sady verify    -f spec.yaml [flags]   audit an already-running container once
  sady print-args -f spec.yaml           show the hardened engine arguments and exit
  sady checks                           list the checks that will be applied
  sady version                          show version and engine info
  sady daemon    -f daemon.yaml          serve the host control socket
  sady status    --socket path [--store id]
  sady coverage  --socket path [--store id]  read-only status with coverage
  sady reprobe   --socket path           refresh source attachments (root)
  sady reset     --socket path --target key
  sady unfreeze  --socket path --target key

common flags:
  -f, --file string   spec file (YAML); required unless noted
  --min-severity      override spec.monitor.min_severity
  --format string     report format per pass: log, text, or json (one JSON
                      document per pass, newline delimited) (default "log")
  --no-summary        suppress the per-pass summary line

run flags:
  --once              run a single verification pass, then exit
  --attach            do not start a container; audit the existing one
  --remove            remove the container when supervision ends
  --stdout path       stream workload stdout to a file instead of discarding
  --stderr path       stream workload stderr to a file instead of discarding
  --daemon-socket path  host daemon control socket (default /run/sady/daemon.sock)
  --store id            configured Podman store ID; optional with one owned store
  --on-daemon-absent     warn_local (default) or refuse

exit codes:
  0  no high-or-worse finding
  1  a high finding was observed
  2  a critical finding was observed (containment failed)
  3  the monitor itself failed
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sady:", err)
		os.Exit(3)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	case "version":
		return cmdVersion()
	case "checks":
		return cmdChecks()
	case "print-args":
		return cmdPrintArgs(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "daemon":
		return cmdDaemon(args[1:])
	case "status", "coverage", "reprobe", "reset", "unfreeze":
		return cmdControl(args[0], args[1:])
	default:
		fmt.Print(usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	path := fs.String("f", "", "daemon config (YAML)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("daemon requires -f config.yaml")
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	svc, err := service.Open(c)
	if err != nil {
		return fmt.Errorf("open daemon state: %w", err)
	}
	defer svc.Close()
	l, err := protocol.Listen(c.Socket, c.SocketGID)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	slog.Info("daemon control socket ready", "socket", c.Socket)
	err = protocol.Serve(ctx, l, svc)
	stop()
	<-done
	return err
}

func cmdControl(method string, args []string) error {
	fs := flag.NewFlagSet(method, flag.ContinueOnError)
	socket := fs.String("socket", "/run/sady/daemon.sock", "daemon control socket")
	store := fs.String("store", "", "configured Podman store ID")
	target := fs.String("target", "", "verified target key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	req := protocol.Request{Method: method, StoreID: *store}
	if method == "coverage" {
		req.Method = "status" // Same authorization and versioned status schema.
	}
	if method == "reset" || method == "unfreeze" {
		if *target == "" {
			return fmt.Errorf("%s requires --target", method)
		}
		req.Payload, _ = json.Marshal(service.TargetRequest{TargetKey: *target})
	}
	ctx, cancel := context.WithTimeout(context.Background(), protocol.Deadline)
	defer cancel()
	resp, err := protocol.Call(ctx, *socket, req)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(resp); err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("daemon %s: %s", resp.Error.Code, resp.Error.Message)
	}
	return nil
}

func cmdVersion() error {
	eng := podman.New(podman.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := eng.Version(ctx)
	if err != nil {
		fmt.Printf("sady dev; engine %s version unknown (%v)\n", eng.Name(), err)
		return nil
	}
	fmt.Printf("sady dev; engine %s %s\n", eng.Name(), v)
	return nil
}

func cmdChecks() error {
	fmt.Println("checks applied to every container:")
	for _, c := range verify.DefaultChecks() {
		fmt.Printf("  %-28s %s\n", c.Name(), c.Category())
	}
	return nil
}

// commonFlags are the flags every spec-driven subcommand accepts.
type commonFlags struct {
	file           string
	minSeverity    string
	format         string
	noSummary      bool
	once           bool
	attach         bool
	remove         bool
	stdoutPath     string
	stderrPath     string
	podmanPath     string
	engineArgs     string
	daemonSocket   string
	storeID        string
	onDaemonAbsent string
}

func (c *commonFlags) bind(fs *flag.FlagSet, withRunFlags bool) {
	fs.StringVar(&c.file, "f", "", "spec file (YAML)")
	fs.StringVar(&c.file, "file", "", "spec file (YAML)")
	fs.StringVar(&c.minSeverity, "min-severity", "", "override spec.monitor.min_severity")
	fs.StringVar(&c.format, "format", "log", "report format: text, json or log")
	fs.BoolVar(&c.noSummary, "no-summary", false, "suppress the per-pass summary line")
	fs.StringVar(&c.podmanPath, "podman", "podman", "path to the podman binary")
	fs.StringVar(&c.engineArgs, "engine-arg", "", "extra argument passed to the engine, repeatable via commas")
	if withRunFlags {
		fs.BoolVar(&c.once, "once", false, "run a single verification pass, then exit")
		fs.BoolVar(&c.attach, "attach", false, "do not start a container, audit the existing one")
		fs.BoolVar(&c.remove, "remove", false, "remove the container when supervision ends")
		fs.StringVar(&c.stdoutPath, "stdout", "", "stream workload stdout to this file")
		fs.StringVar(&c.stderrPath, "stderr", "", "stream workload stderr to this file")
		fs.StringVar(&c.daemonSocket, "daemon-socket", "/run/sady/daemon.sock", "daemon control socket")
		fs.StringVar(&c.storeID, "store", "", "configured Podman store ID")
		fs.StringVar(&c.onDaemonAbsent, "on-daemon-absent", "warn_local", "warn_local or refuse")
	}
}

func (c *commonFlags) loadSpec() (spec.Spec, error) {
	if c.file == "" {
		return spec.Spec{}, fmt.Errorf("-f/--file is required")
	}
	return spec.Load(c.file)
}

func (c *commonFlags) newEngine() engine.Engine {
	var extras []string
	if c.engineArgs != "" {
		extras = strings.Split(c.engineArgs, ",")
	}
	return podman.New(podman.Options{Binary: c.podmanPath, ExtraArgs: extras})
}

func (c *commonFlags) newLogger() *slog.Logger {
	level := slog.LevelInfo
	if c.format == "text" {
		level = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func (c *commonFlags) minSeverityOf(s spec.Spec) finding.Severity {
	if c.minSeverity != "" {
		if sev, err := finding.ParseSeverity(c.minSeverity); err == nil {
			return sev
		}
	}
	if s.Monitor.MinSeverity != "" {
		if sev, err := finding.ParseSeverity(s.Monitor.MinSeverity); err == nil {
			return sev
		}
	}
	return finding.Low
}

func cmdPrintArgs(args []string) error {
	var cf commonFlags
	fs := flag.NewFlagSet("print-args", flag.ExitOnError)
	cf.bind(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := cf.loadSpec()
	if err != nil {
		return err
	}
	rendered, err := cf.newEngine().RenderArgs(s)
	if err != nil {
		return err
	}
	fmt.Println(append([]string{cf.podmanPath, "run"}, rendered...))
	return nil
}

func cmdRun(args []string) error {
	var cf commonFlags
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cf.bind(fs, true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := cf.loadSpec()
	if err != nil {
		return err
	}

	if cf.attach && config.Strict(s.Daemon) {
		return fmt.Errorf("strict daemon coverage requires a new managed launch; --attach cannot bind one")
	}

	log := cf.newLogger()
	var summary io.Writer = os.Stderr
	if cf.noSummary {
		summary = io.Discard
	}
	rep := report.New(report.Options{
		Logger:      log,
		Summary:     summary,
		MinSeverity: cf.minSeverityOf(s),
		Deduplicate: true,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	eng := cf.newEngine()
	var start func(context.Context, engine.RunRequest) (monitor.StartResult, error)
	if !cf.attach {
		start = func(ctx context.Context, req engine.RunRequest) (monitor.StartResult, error) {
			invocation := service.Invocation{Binary: cf.podmanPath}
			if cf.engineArgs != "" {
				invocation.ExtraArgs = strings.Split(cf.engineArgs, ",")
			}
			started, err := client.Start(ctx, eng, req, client.Options{Socket: cf.daemonSocket, StoreID: cf.storeID, OnDaemonAbsent: cf.onDaemonAbsent, Invocation: invocation, Logger: log})
			return monitor.StartResult{ID: started.ID, Bound: started.Bound}, err
		}
	}
	m := monitor.New(monitor.Options{
		Spec:     s,
		Engine:   eng,
		Verifier: verify.New(),
		Reporter: rep,
		Logger:   log,
		Stdout:   streamFile(cf.stdoutPath),
		Stderr:   streamFile(cf.stderrPath),
		Once:     cf.once,
		NoRun:    cf.attach,
		Start:    start,
		OnPass:   func(r finding.Report) { writeFormatted(cf.format, os.Stdout, r) },
	})
	res, err := m.Run(ctx)
	if err != nil {
		return err
	}
	if cf.remove {
		if err := eng.Remove(context.Background(), res.ContainerID); err != nil {
			log.Warn("could not remove container", "error", err)
		}
	}
	log.Info("supervision finished", "passes", res.Passes, "worst", res.Worst.String(), "exit_code", res.ExitCode)
	os.Exit(res.ExitCode)
	return nil
}

func cmdVerify(args []string) error {
	var cf commonFlags
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	cf.bind(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := cf.loadSpec()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	r, err := monitor.VerifyOnce(ctx, cf.newEngine(), s, verify.New(), time.Now())
	if err != nil {
		return err
	}
	switch cf.format {
	case "json":
		if err := report.JSON(os.Stdout, r); err != nil {
			return err
		}
	case "text":
		if err := report.Text(os.Stdout, r); err != nil {
			return err
		}
	default:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	worst, any := r.Worst()
	os.Exit(report.ExitCode(worst, any))
	return nil
}

func writeFormatted(format string, w io.Writer, r finding.Report) {
	switch format {
	case "json":
		_ = report.JSON(w, r)
	case "text":
		_ = report.Text(w, r)
	}
}

func streamFile(path string) io.Writer {
	if path == "" {
		return io.Discard
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sady: cannot open stream file:", err)
		return io.Discard
	}
	return f
}
