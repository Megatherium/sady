package verify

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/spec"
)

// CheckRootfsReadOnly reports a writable container root filesystem. A
// read-only root is what stops a workload from dropping a persistence hook
// that a later stage of an attack would pick up.
var CheckRootfsReadOnly = CheckFunc{
	CheckName: "filesystem.rootfs",
	Cat:       finding.CategoryFilesystem,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if in.State.ReadOnlyRoot || !in.Spec.Policy.ReadOnly() {
			return nil
		}
		return []finding.Finding{{
			Severity: finding.High,
			Title:    "container root filesystem is writable",
			Detail:   "spec.policy.read_only_rootfs is set but the engine reports a writable rootfs; the workload can write anywhere in the image",
			Resource: in.State.Name,
			Evidence: map[string]string{"hostconfig.readonlyrootfs": "false"},
		}}
	},
}

// CheckMounts is the mount-policy check: it is where "dir X on the host is
// mounted writable at Y inside the container" is recorded, either as an
// approved exception with its reason or as an unrequested hole.
var CheckMounts = CheckFunc{
	CheckName: "filesystem.mounts",
	Cat:       finding.CategoryFilesystem,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		s := in.Spec
		approved := s.WritableTargets()
		approvedRO := make(map[string]bool, len(s.ReadOnly))
		for _, m := range s.ReadOnly {
			approvedRO[filepath.Clean(m.Target)] = true
		}
		specExtra := make(map[string]bool, len(s.ExtraMounts))
		for _, m := range s.ExtraMounts {
			specExtra[filepath.Clean(m.Target)] = true
		}

		var out []finding.Finding
		for _, m := range in.State.Mounts {
			out = append(out, evaluateMount(in, m, approved, approvedRO, specExtra)...)
		}
		return out
	},
}

func evaluateMount(in Input, m engine.Mount, approved map[string]spec.HostMount, approvedRO, specExtra map[string]bool) []finding.Finding {
	target := filepath.Clean(m.Target)
	source := filepath.Clean(m.Source)
	resource := target

	// Never accept a runtime or engine socket: it is root-equivalent access to
	// the host regardless of the mount mode.
	for _, sock := range in.Spec.Policy.ForbiddenSockets {
		if strings.Contains(source, sock) || strings.Contains(target, sock) {
			return []finding.Finding{{
				Severity: finding.Critical,
				Title:    "container runtime socket is mounted in",
				Detail:   source + " is mounted at " + target + "; access to this socket is equivalent to host root and is never acceptable for an agent workload",
				Resource: resource,
				Evidence: mountEvidence(m),
			}}
		}
	}

	// Whole-host mounts are a finding regardless of mode, because they defeat
	// the read-only root and expose everything the host can see.
	if source == "/" {
		return []finding.Finding{{
			Severity: finding.Critical,
			Title:    "host root filesystem is mounted into the container",
			Detail:   "mounting / at " + target + " exposes the entire host filesystem, including anything the canary scheme relies on",
			Resource: resource,
			Evidence: mountEvidence(m),
		}}
	}
	for _, prefix := range in.Spec.Policy.ForbiddenPathPrefixes {
		p := filepath.Clean(prefix)
		if p == "/" || p == source {
			continue
		}
		if isUnder(source, p) && !isExpectedSystemPath(p) {
			return []finding.Finding{{
				Severity: finding.Critical,
				Title:    "sensitive host path is mounted into the container",
				Detail:   source + " is mounted at " + target + "; " + p + " contains host credentials and control surfaces an agent must not see",
				Resource: resource,
				Evidence: mountEvidence(m),
			}}
		}
	}

	// Mount mode versus policy.
	if approved, ok := approved[target]; ok {
		if !m.IsWritable() {
			// Approved writable but mounted read-only is safe, just note it.
			return []finding.Finding{{
				Severity: finding.Info,
				Title:    "approved writable path " + source + " is mounted read-only at " + target,
				Detail:   "declared reason: " + orNone(approved.Reason),
				Resource: resource,
				Evidence: mountEvidence(m),
			}}
		}
		return []finding.Finding{{
			Severity: finding.Info,
			Title:    "approved exception: " + source + " is writable at " + target + " inside the container",
			Detail:   "declared reason: " + orNone(approved.Reason) + "; the workload can create, modify and delete anything in this path",
			Resource: resource,
			Evidence: mountEvidence(m),
		}}
	}
	if approvedRO[target] {
		if m.IsWritable() {
			return []finding.Finding{{
				Severity: finding.High,
				Title:    "read-only host path " + source + " is mounted writable at " + target,
				Detail:   "the spec declared this mount read-only; the workload can now modify host files",
				Resource: resource,
				Evidence: mountEvidence(m),
			}}
		}
		return nil
	}
	if specExtra[target] {
		// Extra mounts are allowed but always surfaced, so a review of the
		// report is enough to see the full writable surface.
		sev := finding.Info
		if m.IsWritable() {
			sev = finding.Medium
		}
		return []finding.Finding{{
			Severity: sev,
			Title:    "extra mount: " + source + " mounted " + modeWord(m) + " at " + target,
			Detail:   "declared under spec.extra_mounts; every extra mount should have a written reason",
			Resource: resource,
			Evidence: mountEvidence(m),
		}}
	}

	// Anything left is a mount nobody declared. A writable one is a real
	// hole: the workload can modify host files the operator never intended
	// to expose.
	sev := finding.Low
	detail := source + " is mounted read-only at " + target + " but is not declared in the spec"
	if m.IsWritable() {
		sev = finding.High
		detail = source + " is writable at " + target + " inside the container but is not a declared scratch path; the workload can create, modify and delete host files there"
	}
	return []finding.Finding{{
		Severity: sev,
		Title:    "undeclared mount " + source + " " + modeWord(m) + " at " + target,
		Detail:   detail,
		Resource: resource,
		Evidence: mountEvidence(m),
	}}
}

// CheckMountOptions reports mounts that keep risky mount semantics even when
// the path itself is legitimate.
var CheckMountOptions = CheckFunc{
	CheckName: "filesystem.mount_options",
	Cat:       finding.CategoryFilesystem,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		var out []finding.Finding
		for _, m := range in.State.Mounts {
			// Shared or slave propagation lets a mount created inside the
			// container propagate back to the host mount namespace.
			switch m.Propagation {
			case "rshared", "rslave", "shared", "slave":
				out = append(out, finding.Finding{
					Severity: finding.High,
					Title:    "mount at " + m.Target + " has " + m.Propagation + " propagation",
					Detail:   "a mount created under this path can propagate to the host; use rprivate for container mounts",
					Resource: m.Target,
					Evidence: mountEvidence(m),
				})
			}
			if m.IsWritable() && m.HasOption("rw") && m.HasOption("rbind") && m.Source == "/" {
				out = append(out, finding.Finding{
					Severity: finding.Critical,
					Title:    "writable recursive bind of the host root filesystem",
					Resource: m.Target,
					Evidence: mountEvidence(m),
				})
			}
		}
		return out
	},
}

// CheckDevices reports device nodes that were not requested, and calls out
// the raw-disk and kernel-interaction nodes explicitly.
var CheckDevices = CheckFunc{
	CheckName: "filesystem.devices",
	Cat:       finding.CategoryFilesystem,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		allowed := make(map[string]bool, len(in.Spec.Policy.AllowedDevices))
		for _, d := range in.Spec.Policy.AllowedDevices {
			allowed[filepath.Clean(d)] = true
		}
		var out []finding.Finding
		for _, d := range in.State.Devices {
			host := filepath.Clean(d.PathOnHost)
			switch {
			case isRawBlockDevice(host) || isKernelDevice(host):
				out = append(out, finding.Finding{
					Severity: finding.Critical,
					Title:    "high-risk device exposed: " + host,
					Detail:   "raw block devices and /dev/mem-style nodes give the workload direct host kernel or disk access",
					Resource: host,
					Evidence: map[string]string{"in_container": d.PathInCtr, "permissions": d.Permissions},
				})
			case !allowed[host] && !allowed[d.PathInCtr]:
				out = append(out, finding.Finding{
					Severity: finding.High,
					Title:    "undeclared device exposed: " + host + " at " + d.PathInCtr,
					Detail:   "not in spec.policy.allowed_devices; a new device node under the container's /dev is a classic escape signal",
					Resource: host,
					Evidence: map[string]string{"in_container": d.PathInCtr, "permissions": d.Permissions},
				})
			}
		}
		return out
	},
}

// CheckTmpfs notes writable in-memory filesystems, which are expected for
// scratch space, and flags exec-enabled ones.
var CheckTmpfs = CheckFunc{
	CheckName: "filesystem.tmpfs",
	Cat:       finding.CategoryFilesystem,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		var out []finding.Finding
		for target, opts := range in.State.Tmpfs {
			target = filepath.Clean(target)
			// "noexec" contains "exec"; compare whole options instead.
			has := func(want string) bool {
				for _, o := range strings.Split(opts, ",") {
					if o == want {
						return true
					}
				}
				return false
			}
			sev := finding.Info
			if has("exec") {
				sev = finding.Low
			}
			out = append(out, finding.Finding{
				Severity: sev,
				Title:    "writable tmpfs at " + target + " (" + opts + ")",
				Detail:   "tmpfs is writable by design and lives only in memory; exec means the workload can also run code from it",
				Resource: target,
				Evidence: map[string]string{"options": opts},
			})
		}
		return out
	},
}

func mountEvidence(m engine.Mount) map[string]string {
	ev := map[string]string{
		"source":      m.Source,
		"target":      m.Target,
		"type":        m.Type,
		"mode":        modeWord(m),
		"propagation": m.Propagation,
	}
	if o := m.OptionsString(); o != "" {
		ev["options"] = o
	}
	return ev
}

func modeWord(m engine.Mount) string {
	if m.IsWritable() {
		return "writable"
	}
	return "read-only"
}

func orNone(s string) string {
	if s == "" {
		return "(none given)"
	}
	return s
}

// isUnder reports whether path is strictly below base.
func isUnder(path, base string) bool {
	if base == "/" {
		return path != "/"
	}
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel != "." && !strings.HasPrefix(rel, "..")
}

// isExpectedSystemPath excludes prefixes that are structural rather than
// sensitive, so a normal /var/lib/... scratch directory is not reported while
// /root or /boot still are.
func isExpectedSystemPath(prefix string) bool {
	switch prefix {
	case "/var/lib", "/run", "/var/run", "/usr", "/lib", "/lib64", "/opt", "/srv", "/home", "/media", "/mnt":
		return true
	}
	return false
}

func isRawBlockDevice(path string) bool {
	base := filepath.Base(path)
	for _, prefix := range []string{"sd", "nvme", "vd", "hd", "xvd", "mmcblk", "loop", "dm-", "md", "zram"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}

func isKernelDevice(path string) bool {
	switch filepath.Base(path) {
	case "mem", "kmem", "port", "kmsg", "kvm", "oldmem", "crash", "sbp", "nvram":
		return true
	}
	return false
}
