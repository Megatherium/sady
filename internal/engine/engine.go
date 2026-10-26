// Package engine defines the container-engine boundary: a small interface the
// runner and verifier talk to, plus the neutral state model they operate on.
//
// Nothing above this package knows that podman is the engine. Adding another
// engine later means implementing Engine and mapping its inspect output onto
// State; all checks stay as they are.
package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sloth/sady/internal/spec"
)

// ErrNotFound is returned when the named container does not exist.
var ErrNotFound = errors.New("container not found")

// State is the engine-neutral view of a container. It is a projection of
// `podman inspect`, trimmed to the fields the checks reason about. Keeping it
// minimal means a new engine only has to fill in what it can see; unknown
// fields become Unknown* and the corresponding check reports "cannot verify"
// instead of silently passing.
type State struct {
	ID    string
	Name  string
	Image string
	// Created is the container creation timestamp.
	Created time.Time
	// StartedAt is when the workload process started.
	StartedAt time.Time

	// Status is the raw engine status string: running, exited, ...
	Status string
	// Running includes paused containers, whose processes and cgroups remain
	// live. Paused separately describes suspension of those processes.
	Running bool
	Paused  bool
	// PID is the host PID of the workload's init, 0 if not running.
	PID int
	// ExitCode is set once the container stops.
	ExitCode int
	// RestartCount is how often the engine restarted the workload.
	RestartCount int
	// CgroupPath is the host cgroup of the container.
	CgroupPath string
	// Runtime is the OCI runtime name, e.g. oci, crun, kata.
	Runtime string
	// Labels and CreateCommand are engine-recorded launch evidence.
	Labels        map[string]string
	CreateCommand []string

	// Root user identity.
	User         string
	Privileged   bool
	ReadOnlyRoot bool
	// UsernsMode is the user namespace setting: "", "host", "keep-id:uid=...".
	UsernsMode string

	// Capabilities as seen by the engine.
	CapAdd          []string
	CapDrop         []string
	EffectiveCaps   []string
	BoundingCaps    []string
	AmbientCaps     []string
	SecurityOptions []string
	AppArmorProfile string
	// SELinuxLabel is the container process label, e.g. container_t:s0:...
	SELinuxLabel string

	// Namespaces.
	PidMode      string
	IpcMode      string
	UTSMode      string
	NetworkMode  string
	CgroupMode   string
	UsernsIsHost bool

	// Devices are device nodes exposed to the container.
	Devices []Device
	// Mounts are the mounts the engine set up.
	Mounts []Mount
	// Tmpfs are memory filesystems.
	Tmpfs map[string]string
	// Binds is the raw bind string list, used to catch options the
	// structured Mounts view normalises away.
	Binds []string

	// Resources.
	PidsLimit int64
	Memory    int64
	CPUs      float64
	// NoNewPrivileges is derived from SecurityOptions.
	NoNewPrivileges bool
	// SeccompProfile is derived from SecurityOptions.
	SeccompProfile string

	// Env is the container environment.
	Env []string
	// Cmd is the resolved command line.
	Cmd []string
}

// Device is a device node passed into the container.
type Device struct {
	PathOnHost string
	PathInCtr  string
	// Permissions is the cgroup device permission string, e.g. "rwm".
	Permissions string
}

// Mount is a host path made visible in the container.
type Mount struct {
	// Type is bind, volume, tmpfs, ...
	Type string
	// Source is the host path (empty for tmpfs).
	Source string
	// Target is the in-container path.
	Target string
	// ReadOnly reports the mode the engine applied.
	ReadOnly bool
	// Options are the mount options, e.g. nosuid, nodev, rbind.
	Options []string
	// Propagation is rprivate, rshared, rslave, runbindable...
	Propagation string
}

// IsWritable reports whether the mount allows writes.
func (m Mount) IsWritable() bool { return !m.ReadOnly }

// HasOption reports whether the mount carries the given option.
func (m Mount) HasOption(opt string) bool {
	for _, o := range m.Options {
		if o == opt {
			return true
		}
	}
	return false
}

// OptionsString joins the mount options for evidence fields.
func (m Mount) OptionsString() string {
	if len(m.Options) == 0 {
		return ""
	}
	out := ""
	for i, o := range m.Options {
		if i > 0 {
			out += ","
		}
		out += o
	}
	return out
}

// HasOption reports whether a comma/space separated security option list
// contains opt.
func HasOption(list []string, opt string) bool {
	for _, o := range list {
		if o == opt {
			return true
		}
	}
	return false
}

// RunRequest is everything needed to start a container.
type RunRequest struct {
	Spec spec.Spec
	// Args are the pre-rendered engine arguments, so engines that need
	// bespoke rendering can override the hardened defaults.
	Args []string
	// Labels are added as engine flags before the image, after prepare.
	Labels map[string]string
	// AttachStdout/Stderr stream the workload output to the caller's io.
	Stdout, Stderr interface{ Write([]byte) (int, error) }
}

// Event is a Podman lifecycle notification. It is a hint to reconcile by ID,
// not proof that a target is still in the state described by the event.
type Event struct {
	ContainerID string
	Action      string
	At          time.Time
}

// Inventory is the narrow extension used by the daemon's target registry.
// All methods operate in one operator-configured Podman store.
type Inventory interface {
	InspectID(context.Context, string) (State, error)
	ListManaged(context.Context) ([]State, error)
	Events(context.Context, time.Time, func(Event) error) error
}

// Engine starts, observes and stops sandboxed workloads.
type Engine interface {
	// Name identifies the engine in logs ("podman").
	Name() string
	// RenderArgs returns the hardened engine arguments for a spec. It is
	// exposed so `sady print-args` can show exactly what would run.
	RenderArgs(s spec.Spec) ([]string, error)
	// Run starts the container and returns once the engine has confirmed it
	// is up. Output is streamed to req.Stdout/Stderr when set.
	Run(ctx context.Context, req RunRequest) (string, error)
	// Inspect returns the current state of a container.
	Inspect(ctx context.Context, name string) (State, error)
	// Logs returns output collected from the workload.
	Logs(ctx context.Context, name string) ([]byte, error)
	// Action performs a containment action: freeze, unfreeze, kill, stop.
	Action(ctx context.Context, name, action string) error
	// Remove deletes the container record.
	Remove(ctx context.Context, name string) error
}

// CommandError describes a non-zero exit from an engine CLI, preserving stderr
// because that is where the useful part of the message lives.
type CommandError struct {
	Binary  string
	Args    []string
	Stderr  string
	Code    int
	wrapped error
}

// NewCommandError builds a CommandError for a failed engine invocation.
func NewCommandError(binary string, args []string, stderr string, code int, err error) *CommandError {
	return &CommandError{Binary: binary, Args: args, Stderr: stderr, Code: code, wrapped: err}
}

func (e *CommandError) Error() string {
	msg := fmt.Sprintf("%s %v: exit status %d", e.Binary, e.Args, e.Code)
	if e.Stderr != "" {
		msg += ": " + e.Stderr
	}
	return msg
}

func (e *CommandError) Unwrap() error { return e.wrapped }
