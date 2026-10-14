// Package spec describes the sandbox we intend to create: the workload, the
// hardening knobs applied to it, the writable exceptions we grant on purpose,
// and how the monitor should react.
//
// A spec is the single source of truth. It is used twice: first to build
// container-engine arguments, then as the expected baseline that the verifier
// compares live container state against. Any gap between the two is a bug in
// the engine adapter (or an escape), and the drift check in internal/verify
// makes that gap visible.
package spec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sloth/sady/internal/finding"
)

// Spec is a complete sandbox definition.
type Spec struct {
	// Name is the container name, unique on the host.
	Name string `yaml:"name"`
	// Image is the container image reference.
	Image string `yaml:"image"`
	// Command overrides the image entrypoint/cmd.
	Command []string `yaml:"command,omitempty"`
	// User is the in-container user, "uid:gid". Empty means the image
	// default, which is root for most images and therefore a finding.
	User string `yaml:"user,omitempty"`
	// Env are extra environment variables.
	Env []string `yaml:"env,omitempty"`
	// WorkDir overrides the working directory.
	WorkDir string `yaml:"work_dir,omitempty"`
	// Hostname overrides the container hostname.
	Hostname string `yaml:"hostname,omitempty"`

	// Writable are host paths deliberately exposed read-write, e.g. a
	// scratch dir. Anything writable and not listed here is reported.
	Writable []HostMount `yaml:"writable,omitempty"`
	// ReadOnly are host paths exposed read-only to the workload.
	ReadOnly []HostMount `yaml:"read_only_mounts,omitempty"`
	// Tmpfs are in-container memory filesystems (writable by design).
	Tmpfs []string `yaml:"tmpfs,omitempty"`
	// Devices are device nodes to expose, e.g. "/dev/null:/dev/null".
	Devices []string `yaml:"devices,omitempty"`
	// ExtraMounts are additional mounts with fully explicit options; these
	// are always reported so nothing escapes review by being "extra".
	ExtraMounts []ExtraMount `yaml:"extra_mounts,omitempty"`

	// Resources are non-security resource limits.
	Resources Resources `yaml:"resources,omitempty"`

	// Network records egress intent. Host enforcement requires separately
	// opted-in, measured daemon rules; rootless/shared paths may remain gaps.
	Network Network `yaml:"network,omitempty"`

	// Policy lists capabilities the workload may keep. Everything else is
	// dropped. DefaultPolicy returns the built-in allowlist.
	Policy Policy `yaml:"policy,omitempty"`

	// Monitor configures the watch loop.
	Monitor Monitor `yaml:"monitor,omitempty"`
	// Daemon requires host-side coverage before a managed launch is allowed.
	Daemon DaemonRequirements `yaml:"daemon,omitempty"`
}

// DaemonRequirements are workload minimums. The host daemon may add requirements,
// but a workload cannot remove host policy requirements.
type DaemonRequirements struct {
	Required          bool `yaml:"required,omitempty" json:"required,omitempty"`
	EventTime         bool `yaml:"event_time,omitempty" json:"event_time,omitempty"`
	CanaryAttribution bool `yaml:"canary_attribution,omitempty" json:"canary_attribution,omitempty"`
	RemoteDelivery    bool `yaml:"remote_delivery,omitempty" json:"remote_delivery,omitempty"`
	ContinuousEvents  bool `yaml:"continuous_events,omitempty" json:"continuous_events,omitempty"`
}

// HostMount is a host path exposed to the container with a stated reason.
// The same type describes both writable exceptions and read-only mounts; the
// list a mount appears in decides how it is rendered and how it is reported.
type HostMount struct {
	// Source is the host path. It must be absolute.
	Source string `yaml:"source"`
	// Target is the in-container path. Defaults to Source.
	Target string `yaml:"target,omitempty"`
	// Reason is free text recorded in reports so operators know why the
	// exception exists.
	Reason string `yaml:"reason,omitempty"`
	// ReadOnly forces read-only mode even inside the writable list, for
	// paths that were demoted but should stay documented.
	ReadOnly bool `yaml:"read_only,omitempty"`
}

// ExtraMount is a mount with explicit options, always reported.
type ExtraMount struct {
	Source  string   `yaml:"source"`
	Target  string   `yaml:"target"`
	Mode    string   `yaml:"mode,omitempty"`
	Options []string `yaml:"options,omitempty"`
	Reason  string   `yaml:"reason,omitempty"`
}

// Resources are podman resource flags. Zero means "engine default".
type Resources struct {
	CPUs           float64 `yaml:"cpus,omitempty"`
	Memory         string  `yaml:"memory,omitempty"`
	MemorySwap     string  `yaml:"memory_swap,omitempty"`
	PidsLimit      int64   `yaml:"pids_limit,omitempty"`
	DiskQuota      string  `yaml:"disk_quota,omitempty"`
	CPUPeriod      int64   `yaml:"cpu_period,omitempty"`
	CPUQuota       int64   `yaml:"cpu_quota,omitempty"`
	CPUShares      int64   `yaml:"cpu_shares,omitempty"`
	IOWeight       int64   `yaml:"io_weight,omitempty"`
	NoNewPrivilege bool    `yaml:"no_new_privilege,omitempty"`
}

// Network records intended egress policy. Verification only reports whether
// the container is on the host network; actual filtering happens host-side.
type Network struct {
	// Mode is "private" (default, own netns) or "slirp4netns"/"pasta".
	Mode string `yaml:"mode,omitempty"`
	// DisallowHostAccess is intent until corresponding host rules are verified.
	DisallowHostAccess bool     `yaml:"disallow_host_access,omitempty"`
	AllowedEgress      []string `yaml:"allowed_egress,omitempty"`
	DNS                []string `yaml:"dns,omitempty"`
}

// Policy captures the containment invariants we enforce and check.
//
// The boolean fields are pointers on purpose. A plain bool cannot distinguish
// "the operator wrote read_only_rootfs: false" from "the operator did not
// mention it", and silently re-enabling a hardening flag the operator turned
// off is exactly the failure this project exists to prevent. A nil field
// means "use the default"; true and false are both honoured as written.
type Policy struct {
	// ReadOnlyRootFS requires the root filesystem to be read-only.
	ReadOnlyRootFS *bool `yaml:"read_only_rootfs"`
	// DropAllCapabilities drops every capability and re-adds AllowedCapabilities.
	DropAllCapabilities *bool `yaml:"drop_all_capabilities"`
	// AllowedCapabilities is the complete set the workload may keep.
	AllowedCapabilities []string `yaml:"allowed_capabilities,omitempty"`
	// ForbiddenCapabilities are always a finding if present, even if also
	// allowed. Empty means "everything outside AllowedCapabilities".
	ForbiddenCapabilities []string `yaml:"forbidden_capabilities,omitempty"`
	// NoNewPrivileges requires --security-opt=no-new-privileges.
	NoNewPrivileges *bool `yaml:"no_new_privileges"`
	// SeccompProfile is a path to a seccomp JSON profile; empty means
	// "podman default".
	SeccompProfile string `yaml:"seccomp_profile,omitempty"`
	// AppArmorProfile is a profile name; empty means engine default.
	AppArmorProfile string `yaml:"apparmor_profile,omitempty"`
	// SELinux requires a confined process label (container_t or stricter).
	SELinux *bool `yaml:"selinux"`
	// PrivateNamespaces requires private pid/ipc/cgroup namespaces.
	PrivateNamespaces *bool `yaml:"private_namespaces"`
	// DisallowHostNetwork forbids host network mode.
	DisallowHostNetwork *bool `yaml:"disallow_host_network"`
	// NonRootUser requires the container user to be a non-zero uid.
	NonRootUser *bool `yaml:"non_root_user"`
	// UsernsMode is the user namespace mode passed to the engine:
	// "" (engine default, i.e. rootless mapping for rootless podman),
	// "host", "keep-id", "auto", ...
	UsernsMode string `yaml:"userns_mode,omitempty"`
	// AllowedDevices are device nodes the workload may use.
	AllowedDevices []string `yaml:"allowed_devices,omitempty"`
	// ForbiddenPathPrefixes are host paths that must never appear as a
	// mount source. Defaults to DefaultForbiddenPathPrefixes.
	ForbiddenPathPrefixes []string `yaml:"forbidden_path_prefixes,omitempty"`
	// ForbiddenPorts are sockets that must never be mounted in.
	ForbiddenSockets []string `yaml:"forbidden_sockets,omitempty"`
}

// Monitor configures the verification loop.
type Monitor struct {
	// Interval between verification passes. Default 5s.
	Interval Duration `yaml:"interval,omitempty"`
	// MinSeverity is the lowest severity that gets logged/reported.
	MinSeverity string `yaml:"min_severity,omitempty"`
	// ActionOnBreach is what to do when a finding reaches ActionSeverity:
	// "log" (default), "freeze", "kill" or "stop".
	ActionOnBreach string `yaml:"action_on_breach,omitempty"`
	// ActionSeverity is the severity that triggers ActionOnBreach.
	ActionSeverity string `yaml:"action_severity,omitempty"`
	// ReportClean emits an info line for passing checks and for every
	// granted exception, so the audit trail shows the full picture.
	ReportClean bool `yaml:"report_clean,omitempty"`
}

// Duration is a time.Duration that unmarshals from YAML strings like "5s".
type Duration struct{ time.Duration }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// DefaultPolicy is the containment policy applied when a spec leaves the
// corresponding field unset: locked down except for what an agent needs.
func DefaultPolicy() Policy {
	return Policy{
		ReadOnlyRootFS:      yes(),
		DropAllCapabilities: yes(),
		AllowedCapabilities: []string{"CAP_CHOWN", "CAP_FOWNER", "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP", "CAP_FSETID"},
		ForbiddenCapabilities: []string{
			"CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO",
			"CAP_MKNOD", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_DAC_READ_SEARCH",
			"CAP_SYS_BOOT", "CAP_SYS_PACCT", "CAP_AUDIT_CONTROL", "CAP_AUDIT_WRITE",
			"CAP_BPF", "CAP_PERFMON", "CAP_CHECKPOINT_RESTORE",
		},
		NoNewPrivileges:     yes(),
		SELinux:             yes(),
		PrivateNamespaces:   yes(),
		DisallowHostNetwork: yes(),
		NonRootUser:         yes(),
		AllowedDevices:      []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"},
		ForbiddenSockets:    []string{"docker.sock", "podman.sock", "containerd.sock", "lxd.sock", "libpod.sock", "systemd/private"},
	}
}

// DefaultForbiddenPathPrefixes are host locations an agent workload must never
// see mounted, regardless of mode.
func DefaultForbiddenPathPrefixes() []string {
	return []string{
		"/", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt",
		"/opt", "/proc", "/root", "/run", "/srv", "/sys", "/usr", "/var/lib/lxc",
		"/var/lib/containers", "/var/lib/docker", "/var/lib/incus", "/var/lib/kubelet",
		"/var/run", "/sysroot",
	}
}

// Default returns a Spec named "agent" using the default hardening profile.
// Callers fill in the workload details; verify defaults leaves the whole spec
// usable as-is.
func Default() Spec {
	return Spec{
		Name:   "agent",
		Image:  "docker.io/library/alpine:latest",
		Policy: DefaultPolicy(),
		Monitor: Monitor{
			Interval:       Duration{Duration: defaultInterval},
			MinSeverity:    "low",
			ActionOnBreach: "log",
			ActionSeverity: "critical",
			ReportClean:    false,
		},
	}
}

const defaultInterval = 5 * time.Second

// Load reads a YAML spec file and fills unset fields from Default.
func Load(path string) (Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Spec{}, err
	}
	var s Spec
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return Spec{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return s.ApplyDefaults()
}

// ApplyDefaults fills unset policy/monitor fields from Default and returns the
// completed spec. Booleans need explicit opt-out, so policy booleans are
// only defaulted when the whole policy block is absent.
func (s Spec) ApplyDefaults() (Spec, error) {
	out := s
	def := Default()
	if out.Name == "" {
		out.Name = def.Name
	}
	if out.Image == "" {
		out.Image = def.Image
	}
	if out.Policy.IsZero() {
		out.Policy = def.Policy
	} else {
		p := out.Policy
		if p.ForbiddenPathPrefixes == nil {
			p.ForbiddenPathPrefixes = def.Policy.ForbiddenPathPrefixes
		}
		if p.ForbiddenSockets == nil {
			p.ForbiddenSockets = def.Policy.ForbiddenSockets
		}
		if p.AllowedCapabilities == nil {
			p.AllowedCapabilities = def.Policy.AllowedCapabilities
		}
		if p.ForbiddenCapabilities == nil {
			p.ForbiddenCapabilities = def.Policy.ForbiddenCapabilities
		}
		if p.AllowedDevices == nil {
			p.AllowedDevices = def.Policy.AllowedDevices
		}
		out.Policy = p
	}
	if out.Monitor.Interval.Duration == 0 {
		out.Monitor.Interval = def.Monitor.Interval
	}
	if out.Monitor.MinSeverity == "" {
		out.Monitor.MinSeverity = def.Monitor.MinSeverity
	}
	if out.Monitor.ActionOnBreach == "" {
		out.Monitor.ActionOnBreach = def.Monitor.ActionOnBreach
	}
	if out.Monitor.ActionSeverity == "" {
		out.Monitor.ActionSeverity = def.Monitor.ActionSeverity
	}
	if out.Network.Mode == "" {
		out.Network.Mode = "private"
	}
	for i := range out.Writable {
		if out.Writable[i].Target == "" {
			out.Writable[i].Target = out.Writable[i].Source
		}
	}
	for i := range out.ReadOnly {
		if out.ReadOnly[i].Target == "" {
			out.ReadOnly[i].Target = out.ReadOnly[i].Source
		}
	}
	if err := out.Validate(); err != nil {
		return Spec{}, err
	}
	return out, nil
}

// IsZero reports whether no policy field was set at all, in which case
// DefaultPolicy applies. Booleans are not auto-set otherwise: an explicit
// false is a real opt-out from hardening and must be honoured.
func (p Policy) IsZero() bool {
	return len(p.AllowedCapabilities) == 0 && len(p.ForbiddenCapabilities) == 0 &&
		len(p.AllowedDevices) == 0 && len(p.ForbiddenPathPrefixes) == 0 &&
		len(p.ForbiddenSockets) == 0 && p.SeccompProfile == "" && p.AppArmorProfile == "" &&
		p.ReadOnlyRootFS == nil && p.DropAllCapabilities == nil && p.NoNewPrivileges == nil &&
		p.SELinux == nil && p.PrivateNamespaces == nil && p.DisallowHostNetwork == nil &&
		p.NonRootUser == nil && p.UsernsMode == ""
}

// Accessors resolve the tri-state booleans against the defaults, so callers
// never have to think about nil.
func (p Policy) ReadOnly() bool       { return defTrue(p.ReadOnlyRootFS) }
func (p Policy) DropAllCaps() bool    { return defTrue(p.DropAllCapabilities) }
func (p Policy) NoNewPrivs() bool     { return defTrue(p.NoNewPrivileges) }
func (p Policy) SELinuxEnabled() bool { return defTrue(p.SELinux) }
func (p Policy) PrivateNS() bool      { return defTrue(p.PrivateNamespaces) }
func (p Policy) NoHostNetwork() bool  { return defTrue(p.DisallowHostNetwork) }
func (p Policy) NonRoot() bool        { return defTrue(p.NonRootUser) }

func defTrue(b *bool) bool { return b == nil || *b }

func yes() *bool { v := true; return &v }

// Validate rejects specs that cannot produce a meaningfully hardened
// container, and normalises nothing silently: fail fast instead.
func (s Spec) Validate() error {
	var errs []error
	if s.Name == "" {
		errs = append(errs, errors.New("spec.name is required"))
	} else if strings.ContainsAny(s.Name, " \t/:") {
		errs = append(errs, fmt.Errorf("spec.name %q contains characters not allowed in a container name", s.Name))
	}
	if s.Image == "" {
		errs = append(errs, errors.New("spec.image is required"))
	}
	for i, m := range s.Writable {
		switch {
		case m.Source == "":
			errs = append(errs, fmt.Errorf("spec.writable[%d].source is required", i))
		case !filepath.IsAbs(m.Source):
			errs = append(errs, fmt.Errorf("spec.writable[%d].source %q must be an absolute path", i, m.Source))
		case m.Target == "":
			errs = append(errs, fmt.Errorf("spec.writable[%d].target is required", i))
		case !filepath.IsAbs(m.Target):
			errs = append(errs, fmt.Errorf("spec.writable[%d].target %q must be an absolute path", i, m.Target))
		}
	}
	for i, m := range s.ReadOnly {
		switch {
		case m.Source == "":
			errs = append(errs, fmt.Errorf("spec.read_only_mounts[%d].source is required", i))
		case !filepath.IsAbs(m.Source):
			errs = append(errs, fmt.Errorf("spec.read_only_mounts[%d].source %q must be an absolute path", i, m.Source))
		case m.Target == "":
			errs = append(errs, fmt.Errorf("spec.read_only_mounts[%d].target is required", i))
		case !filepath.IsAbs(m.Target):
			errs = append(errs, fmt.Errorf("spec.read_only_mounts[%d].target %q must be an absolute path", i, m.Target))
		}
	}
	for i, m := range s.ExtraMounts {
		if !filepath.IsAbs(m.Source) || !filepath.IsAbs(m.Target) {
			errs = append(errs, fmt.Errorf("spec.extra_mounts[%d] needs absolute source and target", i))
		}
	}
	switch s.Monitor.ActionOnBreach {
	case "", "log", "freeze", "kill", "stop":
	default:
		errs = append(errs, fmt.Errorf("spec.monitor.action_on_breach %q must be one of log, freeze, kill, stop", s.Monitor.ActionOnBreach))
	}
	if _, err := finding.ParseSeverity(s.Monitor.ActionSeverity); err != nil && s.Monitor.ActionSeverity != "" {
		errs = append(errs, err)
	}
	if _, err := finding.ParseSeverity(s.Monitor.MinSeverity); err != nil && s.Monitor.MinSeverity != "" {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// WritableTargets returns the set of in-container destinations the spec
// deliberately exposes read-write, mapped to the reason recorded for them.
func (s Spec) WritableTargets() map[string]HostMount {
	out := make(map[string]HostMount, len(s.Writable))
	for _, m := range s.Writable {
		if !m.ReadOnly {
			out[filepath.Clean(m.Target)] = m
		}
	}
	return out
}
