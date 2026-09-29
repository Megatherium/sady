// Package harden renders a spec into hardened container-engine arguments.
//
// This is the only place that knows how a spec becomes command-line flags, and
// it is deliberately boring: every security-relevant flag comes straight from
// spec.Policy, so what gets verified later (internal/verify) is what was asked
// for here. Where a choice could be silently upgraded by the engine, the
// default is written out explicitly rather than inherited.
package harden

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/sloth/sady/internal/spec"
)

// DefaultSeccompProfile is podman's own default seccomp profile, referenced
// explicitly so the applied configuration is visible in `podman inspect`
// instead of being an invisible engine default.
const DefaultSeccompProfile = "/usr/share/containers/seccomp.json"

// DefaultTmpfs are the in-container scratch filesystems a read-only root
// filesystem still needs. nodev/nosuid/noexec by default; an agent that must
// execute from /tmp should say so in the spec.
var DefaultTmpfs = []string{
	"/tmp:rw,nosuid,nodev,noexec,size=64m",
	"/run:rw,nosuid,nodev,noexec,size=16m",
}

// Options tune argument rendering for engine-specific dialects.
type Options struct {
	// Binary is the engine executable, e.g. "podman".
	Binary string
	// SeccompProfileOverride replaces the spec's seccomp profile.
	SeccompProfileOverride string
	// DisableSeccomp drops seccomp entirely; only for debugging, the
	// verifier will report it.
	DisableSeccomp bool
	// Extras are appended verbatim, for escape hatches during debugging.
	Extras []string
}

// Args renders the full `podman run` argument vector (without the binary).
func Args(s spec.Spec, opts Options) ([]string, error) {
	var a []string
	add := func(format string, args ...any) {
		a = append(a, fmt.Sprintf(format, args...))
	}

	add("--name=%s", s.Name)
	if s.Hostname != "" {
		add("--hostname=%s", s.Hostname)
	}
	if s.WorkDir != "" {
		add("--workdir=%s", s.WorkDir)
	}
	for _, e := range s.Env {
		add("--env=%s", e)
	}

	// Identity: an explicit non-root uid, never the image default.
	if s.User != "" {
		add("--user=%s", s.User)
	}
	if s.Policy.UsernsMode != "" {
		if s.Policy.UsernsMode == "host" && s.Policy.NonRoot() {
			return nil, fmt.Errorf("spec.policy.userns_mode=host contradicts policy.non_root_user")
		}
		add("--userns=%s", s.Policy.UsernsMode)
	}

	// Filesystem.
	if s.Policy.ReadOnly() {
		add("--read-only")
	}
	for _, w := range s.Writable {
		opts := "rw,nosuid,nodev"
		if w.ReadOnly {
			opts = "ro,nosuid,nodev,noexec"
		}
		add("--volume=%s:%s:%s", filepath.Clean(w.Source), filepath.Clean(w.Target), opts)
	}
	for _, r := range s.ReadOnly {
		add("--volume=%s:%s:ro,nosuid,nodev,noexec", filepath.Clean(r.Source), filepath.Clean(r.Target))
	}
	for _, m := range s.ExtraMounts {
		mode := m.Mode
		if mode == "" {
			mode = defaultExtraMountMode(m)
		}
		for _, o := range m.Options {
			if !strings.Contains(mode, o) {
				mode = appendOption(mode, o)
			}
		}
		add("--mount=type=bind,source=%s,target=%s,%s", filepath.Clean(m.Source), filepath.Clean(m.Target), mode)
	}
	for _, t := range tmpfsList(s) {
		add("--tmpfs=%s", t)
	}
	for _, d := range s.Devices {
		if err := validateDevice(d, s.Policy.AllowedDevices); err != nil {
			return nil, err
		}
		add("--device=%s", d)
	}

	// Privilege.
	if s.Policy.DropAllCaps() {
		add("--cap-drop=ALL")
	}
	for _, c := range s.Policy.AllowedCapabilities {
		add("--cap-add=%s", normalizeCap(c))
	}
	for _, c := range s.Policy.ForbiddenCapabilities {
		for _, a := range s.Policy.AllowedCapabilities {
			if normalizeCap(a) == normalizeCap(c) {
				return nil, fmt.Errorf("capability %s is both allowed and forbidden", normalizeCap(c))
			}
		}
	}
	if s.Policy.NoNewPrivs() {
		add("--security-opt=no-new-privileges")
	}
	seccomp := opts.SeccompProfileOverride
	if seccomp == "" {
		seccomp = s.Policy.SeccompProfile
	}
	switch {
	case opts.DisableSeccomp:
		// left off on purpose; the verifier reports the gap
	case seccomp != "":
		add("--security-opt=seccomp=%s", seccomp)
	default:
		add("--security-opt=seccomp=%s", DefaultSeccompProfile)
	}
	if s.Policy.AppArmorProfile != "" {
		add("--security-opt=apparmor=%s", s.Policy.AppArmorProfile)
	}

	// Isolation.
	if s.Policy.PrivateNS() {
		add("--pid=private")
		add("--cgroupns=private")
		add("--ipc=private")
		add("--uts=private")
	}
	switch s.Network.Mode {
	case "", "private", "slirp4netns", "pasta", "bridge":
		switch s.Network.Mode {
		case "", "private", "pasta":
			// pasta is podman's default rootless network and, unlike
			// slirp4netns, does not hand the container the host loopback.
			add("--network=pasta")
		default:
			add("--network=%s", s.Network.Mode)
		}
	case "host":
		if s.Policy.NoHostNetwork() {
			return nil, fmt.Errorf("spec.network.mode=host contradicts policy.disallow_host_network")
		}
		add("--network=host")
	default:
		return nil, fmt.Errorf("spec.network.mode %q is not supported", s.Network.Mode)
	}
	for _, d := range s.Network.DNS {
		add("--dns=%s", d)
	}

	// Resources.
	r := s.Resources
	if r.CPUs > 0 {
		add("--cpus=%s", strconv.FormatFloat(r.CPUs, 'f', -1, 64))
	}
	if r.Memory != "" {
		add("--memory=%s", r.Memory)
	}
	if r.MemorySwap != "" {
		add("--memory-swap=%s", r.MemorySwap)
	}
	if r.PidsLimit > 0 {
		add("--pids-limit=%d", r.PidsLimit)
	}
	if r.DiskQuota != "" {
		add("--disk-quota=%s", r.DiskQuota)
	}
	if r.CPUPeriod > 0 {
		add("--cpu-period=%d", r.CPUPeriod)
	}
	if r.CPUQuota > 0 {
		add("--cpu-quota=%d", r.CPUQuota)
	}
	if r.CPUShares > 0 {
		add("--cpu-shares=%d", r.CPUShares)
	}
	if r.IOWeight > 0 {
		add("--blkio-weight=%d", r.IOWeight)
	}
	if r.NoNewPrivilege && !s.Policy.NoNewPrivs() {
		add("--security-opt=no-new-privileges")
	}

	// Bookkeeping so a stray `podman ps` can identify managed containers.
	add("--label=sady.managed=true")

	a = append(a, s.Image)
	a = append(a, s.Command...)
	a = append(a, opts.Extras...)
	return a, nil
}

func tmpfsList(s spec.Spec) []string {
	if len(s.Tmpfs) > 0 {
		out := append([]string(nil), s.Tmpfs...)
		return out
	}
	if !s.Policy.ReadOnly() {
		return nil
	}
	return append([]string(nil), DefaultTmpfs...)
}

func defaultExtraMountMode(m spec.ExtraMount) string {
	if hasOption(m.Options, "ro") {
		return "ro,nosuid,nodev,noexec"
	}
	return "rw,nosuid,nodev"
}

func hasOption(opts []string, want string) bool {
	for _, o := range opts {
		if o == want {
			return true
		}
	}
	return false
}

func appendOption(mode, opt string) string {
	if mode == "" {
		return opt
	}
	return mode + "," + opt
}

// normalizeCap accepts "sys_admin", "SYS_ADMIN" and "CAP_SYS_ADMIN".
func normalizeCap(c string) string {
	c = strings.ToUpper(strings.TrimSpace(c))
	if !strings.HasPrefix(c, "CAP_") {
		c = "CAP_" + c
	}
	return c
}

// validateDevice refuses to render a device the policy does not allow. This
// is the last line of defence before a container is asked to expose /dev/sda.
func validateDevice(device string, allowed []string) error {
	hostPath := strings.SplitN(device, ":", 2)[0]
	if !filepath.IsAbs(hostPath) {
		return fmt.Errorf("device %q must start with an absolute host path", device)
	}
	allowedNorm := make([]string, 0, len(allowed))
	for _, a := range allowed {
		allowedNorm = append(allowedNorm, filepath.Clean(a))
	}
	sort.Strings(allowedNorm)
	for _, a := range allowedNorm {
		if filepath.Clean(hostPath) == a {
			return nil
		}
	}
	return fmt.Errorf("device %q is not in policy.allowed_devices (%s)", hostPath, strings.Join(allowedNorm, ", "))
}
