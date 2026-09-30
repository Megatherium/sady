package verify

import (
	"context"
	"strings"

	"github.com/sloth/sady/internal/finding"
)

// CheckNamespaces reports namespaces the engine did not isolate.
var CheckNamespaces = CheckFunc{
	CheckName: "isolation.namespaces",
	Cat:       finding.CategoryIsolation,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if !in.Spec.Policy.PrivateNS() {
			return nil
		}
		modes := []struct {
			name, value string
			ok          []string
			why         string
		}{
			{"pid", in.State.PidMode, []string{"private"}, "a shared pid namespace exposes host processes and allows signalling them"},
			// "shareable" is podman's default: it may be shared with other
			// containers in the same pod, but not with the host, so it is
			// containment-equivalent to private here.
			{"ipc", in.State.IpcMode, []string{"private", "shareable"}, "a shared ipc namespace lets the workload read and write host SysV IPC objects"},
			{"uts", in.State.UTSMode, []string{"private"}, "a shared uts namespace exposes the host hostname and lets the workload change it"},
			{"cgroup", in.State.CgroupMode, []string{"private"}, "a host cgroup namespace plus a writable cgroup mount is a known escape path"},
		}
		var out []finding.Finding
		for _, m := range modes {
			if m.value == "" {
				continue
			}
			if !matchesAny(m.value, m.ok) {
				out = append(out, finding.Finding{
					Severity: finding.High,
					Title:    m.name + " namespace is " + m.value + ", not private",
					Detail:   m.why,
					Resource: m.name,
					Evidence: map[string]string{m.name + "_mode": m.value},
				})
			}
		}
		return out
	},
}

// CheckHostNetwork reports the container sharing the host network stack.
var CheckHostNetwork = CheckFunc{
	CheckName: "isolation.network",
	Cat:       finding.CategoryIsolation,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		mode := strings.ToLower(in.State.NetworkMode)
		if !in.Spec.Policy.NoHostNetwork() || mode == "" {
			return nil
		}
		if mode == "host" || mode == "host:" {
			return []finding.Finding{{
				Severity: finding.High,
				Title:    "container uses the host network namespace",
				Detail:   "the workload can reach every service bound on the host, including management and SSH endpoints, and host-side egress policy can no longer separate it",
				Resource: "network",
				Evidence: map[string]string{"networkmode": in.State.NetworkMode},
			}}
		}
		return nil
	},
}

// CheckUserNamespace reports a host user namespace, which turns container
// root into host root.
var CheckUserNamespace = CheckFunc{
	CheckName: "isolation.userns",
	Cat:       finding.CategoryIsolation,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if !in.State.UsernsIsHost {
			return nil
		}
		return []finding.Finding{{
			Severity: finding.Critical,
			Title:    "container shares the host user namespace",
			Detail:   "without user namespace remapping, uid 0 inside the container is uid 0 on the host; this removes the mapping that makes unprivileged containers worth using",
			Resource: "userns",
			Evidence: map[string]string{"usernsmode": in.State.UsernsMode},
		}}
	},
}

// CheckHostNamespaceLeak is the escape invariant: a process belonging to the
// container must never sit in a host namespace. This is the check that
// actually detects a successful breakout, as opposed to hardening gaps that
// merely make one more likely.
var CheckHostNamespaceLeak = CheckFunc{
	CheckName: "boundary.namespace_leak",
	Cat:       finding.CategoryBoundary,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		h := in.Host
		if !h.Available || len(h.Namespaces) == 0 || len(h.HostNamespaces) == 0 {
			return unverifiable(h, "host namespace comparison", in.State.Running)
		}
		// Host identity is defined by the init process. A workload that
		// creates its own namespaces is normal; joining the host's is not.
		// user is deliberately excluded: rootful defaults may share PID 1's
		// userns, and PrivateNamespaces only requires pid/ipc/cgroup isolation.
		// See docs/daemon.md, "Host user-namespace decision".
		for _, ns := range []string{"mnt", "pid", "net", "uts", "cgroup", "ipc"} {
			ours, ok := h.Namespaces[ns]
			if !ok {
				continue
			}
			theirs, ok := h.HostNamespaces[ns]
			if !ok || ours != theirs {
				continue
			}
			severity := finding.Critical
			detail := "an attributable container task is in the host's " + ns + " namespace (" + ours + "); containment has already failed"
			if ns == "net" {
				severity = finding.High
				detail = "the container shares the host network namespace; that may be intentional, but it removes network isolation"
			}
			return []finding.Finding{{
				Severity: severity,
				Title:    "container process joined the host " + ns + " namespace",
				Detail:   detail,
				Resource: ns,
				Evidence: map[string]string{
					"container":    ours,
					"host_init":    theirs,
					"containerpid": itoa(in.State.PID),
				},
			}}
		}
		return nil
	},
}

// CheckHostCredentials reports container-root that is real host root, and
// notes when a rootless mapping is in effect.
var CheckHostCredentials = CheckFunc{
	CheckName: "boundary.credentials",
	Cat:       finding.CategoryBoundary,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		h := in.Host
		if h.Credentials == nil {
			return unverifiable(h, "process credentials", in.State.Running)
		}
		c := h.Credentials
		if c.IsHostRoot() {
			return []finding.Finding{{
				Severity: finding.Critical,
				Title:    "container process is running as host uid 0",
				Detail:   "a workload that starts as a real root uid can write to cgroup release_agent paths and other host kernel interfaces",
				Resource: "uid",
				Evidence: map[string]string{"status": c.String(), "pid": itoa(in.State.PID)},
			}}
		}
		// Expected picture for rootless: container root is a high host uid.
		if isRootUser(in.State.User) {
			return []finding.Finding{{
				Severity: finding.Info,
				Title:    "container-root maps to unprivileged host uid " + itoa(c.UIDs[0]),
				Detail:   "rootless user namespace mapping is in effect; this is the configuration that makes escape hard",
				Resource: "uid",
				Evidence: map[string]string{"status": c.String()},
			}}
		}
		return nil
	},
}

// CheckMountDrift compares the kernel's view of the container's mount table
// against what the engine declared. A mount target the workload created after
// start is a strong signal of in-container tampering: read-only root is only
// meaningful if nothing can add mounts later.
var CheckMountDrift = CheckFunc{
	CheckName: "boundary.mount_drift",
	Cat:       finding.CategoryBoundary,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		h := in.Host
		if len(h.Mounts) == 0 {
			return unverifiable(h, "live mount table", in.State.Running)
		}
		declared := make(map[string]bool, len(in.State.Mounts))
		for _, m := range in.State.Mounts {
			declared[cleanPath(m.Target)] = true
		}
		// Capture only allows comparison after observation; it cannot
		// establish what happened before the first scan.
		for target := range in.BaselineMounts {
			declared[target] = true
		}
		// The engine always provides these for a functioning container and
		// does not list them among the declared mounts, so they are part of
		// the baseline rather than drift.
		for _, builtin := range engineBaselineMounts {
			declared[builtin] = true
		}

		live := hostMountTargets(h.Mounts)
		var out []finding.Finding
		for target, e := range live {
			if declared[target] {
				continue
			}
			out = append(out, finding.Finding{
				Severity: finding.High,
				Title:    "mount target absent from declared and captured tables: " + target,
				Detail:   "this target is absent from the engine declaration and supplied observation baseline; investigate mount drift. A post-start baseline cannot certify safety before its capture",
				Resource: target,
				Evidence: map[string]string{"source": e.Source, "fstype": e.FSType, "options": strings.Join(e.Options, ",")},
			})
		}
		return out
	},
}

// unverifiable is used when a host-side invariant cannot be evaluated. It is
// deliberately a finding rather than a silent pass: a monitor with no view of
// the host side of the container is itself a blind spot worth knowing about.
func unverifiable(h Host, what string, running bool) []finding.Finding {
	if !running {
		return []finding.Finding{{
			Severity: finding.Info,
			Title:    what + " check is inactive while the container is not running",
			Detail:   "host-side invariants only apply to a live workload; the final pass after exit records the state it stopped in",
			Resource: what,
		}}
	}
	reason := h.Reason
	if reason == "" {
		reason = "host probe returned nothing"
	}
	return []finding.Finding{{
		Severity: finding.Info,
		Title:    "cannot verify " + what,
		Detail:   reason + "; the monitor is running without visibility into the host side of the container",
		Resource: what,
	}}
}

func matchesAny(value string, ok []string) bool {
	for _, o := range ok {
		if value == o || strings.HasPrefix(value, o+":") {
			return true
		}
	}
	return false
}

// CheckUIDMapping reports drift from the captured init mapping. A different
// map may indicate a nested user namespace; it is not proof of an escape.
var CheckUIDMapping = CheckFunc{
	CheckName: "boundary.uid_mapping", Cat: finding.CategoryBoundary,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if !in.State.Running {
			return nil
		}
		if in.Host.UIDMap == "" {
			return unverifiable(in.Host, "host UID mapping", true)
		}
		if in.BaselineUIDMap == "" || in.Host.UIDMap == in.BaselineUIDMap {
			return nil
		}
		return []finding.Finding{{Severity: finding.High, Title: "task UID mapping differs from captured init mapping", Detail: "the host UID mapping changed or a child entered another user namespace; the capture is a post-start observation", Resource: "uid_map", Evidence: map[string]string{"pid": itoa(in.State.PID), "captured": in.BaselineUIDMap, "observed": in.Host.UIDMap}}}
	},
}
