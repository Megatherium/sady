// Package podman adapts the podman CLI to the engine interface.
//
// The adapter is intentionally thin: it renders args, shells out, and maps
// `podman inspect` JSON onto engine.State. No security decision lives here, so
// a bug in this package cannot silently weaken a container; it can only fail
// to start one or report less than it should.
package podman

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/harden"
	"github.com/sloth/sady/internal/spec"
)

// Options configure the adapter.
type Options struct {
	// Binary is the podman executable. Defaults to "podman".
	Binary string
	// GlobalArgs are inserted before the subcommand, e.g. --root.
	GlobalArgs []string
	// Timeout bounds non-run commands (inspect, stop, ...).
	Timeout time.Duration
	// SeccompProfileOverride, DisableSeccomp, ExtraArgs are forwarded to
	// the argument renderer; the escape hatches are for debugging only and
	// the verifier reports whatever results.
	SeccompProfileOverride string
	DisableSeccomp         bool
	ExtraArgs              []string
}

// Engine is a podman-backed engine.Engine.
type Engine struct {
	opts Options
}

// New returns a podman engine.
func New(opts Options) *Engine {
	if opts.Binary == "" {
		opts.Binary = "podman"
	}
	if opts.Timeout == 0 {
		opts.Timeout = 20 * time.Second
	}
	return &Engine{opts: opts}
}

var _ engine.Engine = (*Engine)(nil)

// Name implements engine.Engine.
func (e *Engine) Name() string { return e.opts.Binary }

// RenderArgs implements engine.Engine.
func (e *Engine) RenderArgs(s spec.Spec) ([]string, error) {
	return harden.Args(s, harden.Options{
		Binary:                 e.opts.Binary,
		SeccompProfileOverride: e.opts.SeccompProfileOverride,
		DisableSeccomp:         e.opts.DisableSeccomp,
		Extras:                 e.opts.ExtraArgs,
	})
}

// Run starts a container, streaming its output. It returns as soon as the
// engine reports the container is up, leaving liveness to the monitor.
func (e *Engine) Run(ctx context.Context, req engine.RunRequest) (string, error) {
	args := req.Args
	if args == nil {
		var err error
		args, err = e.RenderArgs(req.Spec)
		if err != nil {
			return "", err
		}
	}
	args = append([]string{"run", "--detach", "--replace"}, args...)

	// podman prints the container id on stdout and diagnostics on stderr, so
	// both are captured while still being forwarded to the caller's streams.
	var out, stderr bytes.Buffer
	cmd := e.command(ctx, args...)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if req.Stdout != nil {
		cmd.Stdout = io.MultiWriter(&out, req.Stdout)
	}
	if req.Stderr != nil {
		cmd.Stderr = io.MultiWriter(&stderr, req.Stderr)
	}
	if err := cmd.Run(); err != nil {
		return "", engine.NewCommandError(e.opts.Binary, args, strings.TrimSpace(stderr.String()), exitCode(err), err)
	}
	return strings.TrimSpace(out.String()), nil
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func (e *Engine) command(ctx context.Context, args ...string) *exec.Cmd {
	full := append(append([]string{}, e.opts.GlobalArgs...), args...)
	return exec.CommandContext(ctx, e.opts.Binary, full...)
}

func (e *Engine) run(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, e.opts.Timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := e.command(ctx, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, engine.NewCommandError(e.opts.Binary, args, strings.TrimSpace(stderr.String()), exitCode(err), err)
	}
	return stdout.Bytes(), nil
}

// Inspect implements engine.Engine.
func (e *Engine) Inspect(ctx context.Context, name string) (engine.State, error) {
	out, err := e.run(ctx, "inspect", "--type", "container", name)
	if err != nil {
		var cmdErr *engine.CommandError
		if errors.As(err, &cmdErr) && strings.Contains(strings.ToLower(cmdErr.Stderr), "no such") {
			return engine.State{}, fmt.Errorf("%w: %s", engine.ErrNotFound, name)
		}
		return engine.State{}, err
	}
	return decodeInspect(out)
}

// Logs implements engine.Engine.
func (e *Engine) Logs(ctx context.Context, name string) ([]byte, error) {
	return e.run(ctx, "logs", "--tail", "200", name)
}

// Action implements engine.Engine for the containment actions the monitor can
// take. Only actions a monitor may plausibly need are allowed.
func (e *Engine) Action(ctx context.Context, name, action string) error {
	var args []string
	switch action {
	case "freeze":
		args = []string{"pause", name}
	case "unfreeze":
		args = []string{"unpause", name}
	case "kill":
		args = []string{"kill", "--signal", "KILL", name}
	case "stop":
		args = []string{"stop", "--time", "5", name}
	default:
		return fmt.Errorf("podman engine: unsupported action %q", action)
	}
	_, err := e.run(ctx, args...)
	return err
}

// Remove implements engine.Engine.
func (e *Engine) Remove(ctx context.Context, name string) error {
	_, err := e.run(ctx, "rm", "--force", name)
	if err != nil {
		var cmdErr *engine.CommandError
		if errors.As(err, &cmdErr) && strings.Contains(strings.ToLower(cmdErr.Stderr), "no such") {
			return nil
		}
	}
	return err
}

// inspectJSON is the subset of `podman inspect` output we decode. Unknown
// fields are ignored on purpose so a podman upgrade cannot break the monitor.
type inspectJSON struct {
	ID                    string `json:"Id"`
	Created               string `json:"Created"`
	Name                  string `json:"Name"`
	ImageName             string `json:"ImageName"`
	EffectiveCaps         []string
	BoundingCaps          []string
	AppArmorProfile       string   `json:"AppArmorProfile"`
	ProcessLabel          string   `json:"ProcessLabel"`
	RestartCount          int      `json:"RestartCount"`
	OCIRuntime            string   `json:"OCIRuntime"`
	EffectiveCapabilities []string `json:"EffectiveCaps"`
	State                 struct {
		Status     string
		Running    bool
		Paused     bool
		Exited     bool
		Dead       bool
		Restarting bool
		Pid        int
		ExitCode   int
		StartedAt  string
		FinishedAt string
		CgroupPath string `json:"CgroupPath"`
	} `json:"State"`
	Config struct {
		User   string
		Env    []string
		Cmd    []string
		Image  string
		Labels map[string]string
	} `json:"Config"`
	Mounts []struct {
		Type        string
		Source      string
		Destination string
		RW          bool
		Options     []string
		Propagation string
	} `json:"Mounts"`
	HostConfig struct {
		Privileged     bool
		ReadonlyRootfs bool
		CapAdd         []string
		CapDrop        []string
		SecurityOpt    []string `json:"SecurityOpt"`
		Devices        []struct {
			PathOnHost        string
			PathInContainer   string
			Permissions       string
			Major             int64
			Minor             int64
			Type              string
			BindMount         string
			ContainerEditspec string
		}
		PidMode     string
		IpcMode     string
		UTSMode     string
		NetworkMode string
		CgroupMode  string
		UsernsMode  string
		Binds       []string
		Tmpfs       map[string]string
		PidsLimit   int64
		Memory      int64
		CPUs        float64
	} `json:"HostConfig"`
}

// DecodeInspect maps raw `podman inspect` JSON onto engine.State.
func DecodeInspect(raw []byte) (engine.State, error) { return decodeInspect(raw) }

func decodeInspect(raw []byte) (engine.State, error) {
	var list []inspectJSON
	if err := json.Unmarshal(raw, &list); err != nil {
		return engine.State{}, fmt.Errorf("decode podman inspect json: %w", err)
	}
	if len(list) == 0 {
		return engine.State{}, engine.ErrNotFound
	}
	d := list[0]
	hc := d.HostConfig

	caps := d.EffectiveCapabilities
	if len(caps) == 0 {
		caps = d.EffectiveCaps
	}
	bounding := d.BoundingCaps

	st := engine.State{
		ID:              d.ID,
		Name:            strings.TrimPrefix(d.Name, "/"),
		Image:           d.ImageName,
		Created:         parseTime(d.Created),
		Status:          d.State.Status,
		Running:         d.State.Running,
		Paused:          d.State.Paused,
		PID:             d.State.Pid,
		ExitCode:        d.State.ExitCode,
		RestartCount:    d.RestartCount,
		CgroupPath:      d.State.CgroupPath,
		Runtime:         d.OCIRuntime,
		User:            d.Config.User,
		Privileged:      hc.Privileged,
		ReadOnlyRoot:    hc.ReadonlyRootfs,
		UsernsMode:      hc.UsernsMode,
		CapAdd:          hc.CapAdd,
		CapDrop:         hc.CapDrop,
		EffectiveCaps:   caps,
		BoundingCaps:    bounding,
		AmbientCaps:     ambientCaps(d),
		SecurityOptions: hc.SecurityOpt,
		AppArmorProfile: d.AppArmorProfile,
		SELinuxLabel:    d.ProcessLabel,
		PidMode:         hc.PidMode,
		IpcMode:         hc.IpcMode,
		UTSMode:         hc.UTSMode,
		NetworkMode:     hc.NetworkMode,
		CgroupMode:      hc.CgroupMode,
		UsernsIsHost:    hc.UsernsMode == "host",
		Tmpfs:           hc.Tmpfs,
		Binds:           hc.Binds,
		PidsLimit:       hc.PidsLimit,
		Memory:          hc.Memory,
		CPUs:            hc.CPUs,
		Env:             d.Config.Env,
		Cmd:             d.Config.Cmd,
		StartedAt:       parseTime(d.State.StartedAt),
	}
	for _, dev := range hc.Devices {
		st.Devices = append(st.Devices, engine.Device{
			PathOnHost:  dev.PathOnHost,
			PathInCtr:   dev.PathInContainer,
			Permissions: dev.Permissions,
		})
	}
	for _, m := range d.Mounts {
		st.Mounts = append(st.Mounts, engine.Mount{
			Type:        m.Type,
			Source:      m.Source,
			Target:      m.Destination,
			ReadOnly:    !m.RW,
			Options:     m.Options,
			Propagation: m.Propagation,
		})
	}
	st.NoNewPrivileges = engine.HasOption(st.SecurityOptions, "no-new-privileges")
	for _, o := range st.SecurityOptions {
		if v, ok := strings.CutPrefix(o, "seccomp="); ok {
			st.SeccompProfile = v
		} else if o == "seccomp" {
			st.SeccompProfile = "default"
		}
	}
	return st, nil
}

func ambientCaps(d inspectJSON) []string {
	var out []string
	for _, o := range d.HostConfig.SecurityOpt {
		if v, ok := strings.CutPrefix(o, "ambient-caps="); ok {
			out = append(out, strings.Split(v, ",")...)
		}
	}
	return out
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// Version reports the engine version, used by `sady version`.
func (e *Engine) Version(ctx context.Context) (string, error) {
	out, err := e.run(ctx, "version", "--format", "{{.Client.Version}}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ExitCodeOf extracts an engine exit code from an error, or -1 if the error
// did not come from a failed process.
func ExitCodeOf(err error) int {
	var cmdErr *engine.CommandError
	if errors.As(err, &cmdErr) {
		return cmdErr.Code
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}
