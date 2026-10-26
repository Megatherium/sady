// Package podman adapts the podman CLI to the engine interface.
//
// The adapter is intentionally thin: it renders args, shells out, and maps
// `podman inspect` JSON onto engine.State. No security decision lives here, so
// a bug in this package cannot silently weaken a container; it can only fail
// to start one or report less than it should.
package podman

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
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
	// RemoteSocket is set only from daemon host config, never a client path.
	RemoteSocket string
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
var _ engine.Inventory = (*Engine)(nil)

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
	args = LaunchArgs(args, req.Labels)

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

// LaunchArgs constructs the actual Podman run argv, including managed labels.
// No implicit --replace is used: a duplicate name must be resolved explicitly.
func LaunchArgs(rendered []string, labels map[string]string) []string {
	args := []string{"run", "--detach"}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		args = append(args, "--label="+key+"="+labels[key])
	}
	return append(args, rendered...)
}

// CreateCommandMatches verifies Podman's recorded invocation against the
// prepared renderer output and launch labels. Missing history fails closed.
func CreateCommandMatches(recorded, rendered []string, labels map[string]string) bool {
	if len(recorded) == 0 || filepath.Base(recorded[0]) != "podman" {
		return false
	}
	return slices.Equal(recorded[1:], LaunchArgs(rendered, labels))
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func (e *Engine) command(ctx context.Context, args ...string) *exec.Cmd {
	full := append([]string{}, e.opts.GlobalArgs...)
	if e.opts.RemoteSocket != "" {
		full = append(full, "--remote", "--url=unix://"+e.opts.RemoteSocket)
	}
	full = append(full, args...)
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

// InspectID refuses shortened IDs and confirms Podman returned that exact ID.
func (e *Engine) InspectID(ctx context.Context, id string) (engine.State, error) {
	if !FullID(id) {
		return engine.State{}, fmt.Errorf("invalid full container ID %q", id)
	}
	st, err := e.Inspect(ctx, id)
	if err != nil {
		return engine.State{}, err
	}
	if st.ID != id {
		return engine.State{}, fmt.Errorf("inspect returned ID %q for requested ID %q", st.ID, id)
	}
	return st, nil
}

// FullID requires Podman's 64-digit immutable identity, not a reusable name
// or abbreviated ID.
func FullID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}

// ListManaged lists every state, then inspects each full ID independently.
func (e *Engine) ListManaged(ctx context.Context) ([]engine.State, error) {
	out, err := e.run(ctx, "ps", "--all", "--no-trunc", "--filter", "label=sady.managed=true", "--format", "json")
	if err != nil {
		return nil, err
	}
	var rows []struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("decode managed Podman list: %w", err)
	}
	states := make([]engine.State, 0, len(rows))
	for _, row := range rows {
		st, err := e.InspectID(ctx, row.ID)
		if err != nil {
			if errors.Is(err, engine.ErrNotFound) {
				continue
			} // removed between ps and inspect
			return nil, err
		}
		if st.Labels["sady.managed"] != "true" {
			return nil, fmt.Errorf("managed list included unlabelled container %s", st.ID)
		}
		states = append(states, st)
	}
	return states, nil
}

// Events streams container lifecycle hints from this configured store.
func (e *Engine) Events(ctx context.Context, since time.Time, emit func(engine.Event) error) error {
	args := []string{"events", "--filter", "type=container", "--filter", "label=sady.managed=true", "--format", "json"}
	if !since.IsZero() {
		args = append(args, "--since", since.Format(time.RFC3339Nano))
	}
	cmd := e.command(ctx, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	var scanErr error
	for scanner.Scan() {
		var row struct {
			ID       string          `json:"ID"`
			Status   string          `json:"Status"`
			Time     json.RawMessage `json:"time"`
			TimeNano int64           `json:"timeNano"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			scanErr = fmt.Errorf("decode Podman event: %w", err)
			break
		}
		if !FullID(row.ID) {
			continue
		}
		at := time.Time{}
		if row.TimeNano > 0 {
			at = time.Unix(0, row.TimeNano)
		} else if len(row.Time) > 0 && string(row.Time) != "null" {
			if row.Time[0] == '"' {
				var stamp string
				if json.Unmarshal(row.Time, &stamp) == nil {
					at = parseTime(stamp)
				}
			} else {
				var seconds int64
				if json.Unmarshal(row.Time, &seconds) == nil {
					at = time.Unix(seconds, 0)
				}
			}
		}
		if err := emit(engine.Event{ContainerID: row.ID, Action: row.Status, At: at}); err != nil {
			scanErr = err
			break
		}
	}
	if err := scanner.Err(); err != nil && scanErr == nil {
		scanErr = err
	}
	if scanErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if scanErr != nil {
		return scanErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("podman events: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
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
		User          string
		Env           []string
		Cmd           []string
		Image         string
		Labels        map[string]string
		CreateCommand []string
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
		ID:      d.ID,
		Name:    strings.TrimPrefix(d.Name, "/"),
		Image:   d.ImageName,
		Created: parseTime(d.Created),
		Status:  d.State.Status,
		// Podman reports Running=false for paused containers. Their init and
		// cgroup are still live: preserve identity checks and allow verified
		// freeze readback/unfreeze rather than classifying them as exited.
		Running:         d.State.Running || d.State.Paused,
		Paused:          d.State.Paused,
		PID:             d.State.Pid,
		ExitCode:        d.State.ExitCode,
		RestartCount:    d.RestartCount,
		CgroupPath:      d.State.CgroupPath,
		Runtime:         d.OCIRuntime,
		Labels:          d.Config.Labels,
		CreateCommand:   d.Config.CreateCommand,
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
