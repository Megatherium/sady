package verify

import (
	"context"
	"path/filepath"
	"strconv"

	"github.com/sloth/sady/internal/finding"
	"github.com/sloth/sady/internal/hostproc"
)

// CheckLiveness reports the container's run state. It is the reason the
// monitor knows when to stop watching, and the reason an unexpected restart or
// exit is not mistaken for a clean shutdown.
var CheckLiveness = CheckFunc{
	CheckName: "runtime.liveness",
	Cat:       finding.CategoryRuntime,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		st := in.State
		switch {
		case st.Running:
			// Restarts after the first start mean the workload is
			// crash-looping, which is worth surfacing even though it is not
			// a containment problem.
			if st.RestartCount > 0 {
				return []finding.Finding{{
					Severity: finding.Medium,
					Title:    "container has restarted " + itoa(st.RestartCount) + " time(s)",
					Detail:   "a crash-looping agent looks like a liveness problem but may be a containment probe failing repeatedly",
					Resource: st.Name,
					Evidence: map[string]string{"status": st.Status, "pid": itoa(st.PID)},
				}}
			}
			return nil
		case st.Status == "exited" || st.Status == "stopped":
			sev := finding.Medium
			detail := "the workload is no longer running; host-side checks are inactive from here on"
			if st.ExitCode != 0 {
				sev = finding.High
				detail = "the workload exited with code " + itoa(st.ExitCode) + "; an agent killed by a seccomp or LSM denial looks exactly like this"
			}
			return []finding.Finding{{
				Severity: sev,
				Title:    "container is not running: " + st.Status,
				Detail:   detail,
				Resource: st.Name,
				Evidence: map[string]string{"status": st.Status, "exitcode": itoa(st.ExitCode)},
			}}
		default:
			return []finding.Finding{{
				Severity: finding.Low,
				Title:    "container is in state " + st.Status,
				Resource: st.Name,
				Evidence: map[string]string{"status": st.Status, "pid": itoa(st.PID)},
			}}
		}
	},
}

func itoa(i int) string         { return strconv.Itoa(i) }
func cleanPath(p string) string { return filepath.Clean(p) }

func hostMountTargets(entries []hostproc.MountEntry) map[string]hostproc.MountEntry {
	out := make(map[string]hostproc.MountEntry, len(entries))
	for _, e := range entries {
		out[filepath.Clean(e.Target)] = e
	}
	return out
}

// engineBaselineMounts are the mount targets a working podman container
// always has. Inspect does not list them under Mounts, so without this
// baseline the rootfs overlay would be indistinguishable from a mount the
// workload created for itself.
var engineBaselineMounts = []string{
	"/",
	"/proc", "/proc/acpi", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger",
	"/dev", "/dev/mqueue", "/dev/pts", "/dev/shm",
	"/sys", "/sys/firmware", "/sys/fs/cgroup", "/sys/kernel/config", "/sys/kernel/debug",
	"/etc/hostname", "/etc/hosts", "/etc/resolv.conf",
	"/run/.containerenv", "/run/secrets", "/mnt/.containerenv",
}
