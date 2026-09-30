// Package hostproc reads host-side process facts that the container engine
// cannot report but the monitor can verify directly: namespace identity, real
// host credentials, and the live mount table.
//
// Everything here is best-effort. A read that fails (process gone, kernel
// restrictions) is reported as unavailable so the caller can degrade to
// "cannot verify" instead of "verified".
package hostproc

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// namespaces tracked for escape detection. mnt and pid are the load-bearing
// ones: a container process sharing the host's mount or PID namespace has
// already broken containment.
var trackedNamespaces = []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"}

// Namespaces returns the namespace links of a process, e.g. mnt:[4026531841].
func Namespaces(pid int) (map[string]string, error) {
	return (Reader{}).Namespaces(pid)
}

func (r Reader) Namespaces(pid int) (map[string]string, error) {
	out := make(map[string]string, len(trackedNamespaces))
	for _, ns := range trackedNamespaces {
		target, err := os.Readlink(filepath.Join(r.root(), strconv.Itoa(pid), "ns", ns))
		if err != nil {
			// One missing namespace is normal (older kernels, or a
			// namespace that the pid cannot see).
			continue
		}
		out[ns] = target
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no namespace links readable for pid %d", pid)
	}
	return out, nil
}

// HostNamespaces returns the namespace links of init (pid 1). It falls back to
// the calling process when pid 1 is not readable, which happens on hosts that
// hide other users' /proc entries; the monitor runs on the same host as the
// container it watches, so its own namespaces are the right reference either
// way. The returned bool reports whether the fallback was used.
func HostNamespaces() (map[string]string, bool, error) {
	if ns, err := Namespaces(1); err == nil {
		return ns, false, nil
	}
	ns, err := Namespaces(os.Getpid())
	if err != nil {
		return nil, false, err
	}
	return ns, true, nil
}

// Credentials is the credential line from /proc/<pid>/status.
type Credentials struct {
	// Real, Effective, Saved and Filesystem uids/gids as decimal ids in
	// the host's namespace. A non-zero Real uid with uid 0 inside the
	// container is the normal rootless picture; a host uid 0 is not.
	UIDs [4]int
	GIDs [4]int
}

// IsHostRoot reports whether any of the uid fields is host uid 0.
func (c Credentials) IsHostRoot() bool {
	for _, uid := range c.UIDs {
		if uid == 0 {
			return true
		}
	}
	return false
}

func (c Credentials) String() string {
	return fmt.Sprintf("uid=%v gid=%v", c.UIDs[:], c.GIDs[:])
}

// CredentialsOf reads the uid/gid lines of /proc/<pid>/status.
func CredentialsOf(pid int) (Credentials, error) {
	return (Reader{}).Credentials(pid)
}

func (r Reader) Credentials(pid int) (Credentials, error) {
	var creds Credentials
	b, err := r.read(pid, "status")
	if err != nil {
		return creds, err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	seen := 0
	for sc.Scan() {
		line := sc.Text()
		var dst *[4]int
		switch {
		case strings.HasPrefix(line, "Uid:"):
			dst = &creds.UIDs
			seen |= 1
		case strings.HasPrefix(line, "Gid:"):
			dst = &creds.GIDs
			seen |= 2
		default:
			continue
		}
		fields := strings.Fields(strings.TrimSpace(line[len(strings.Fields(line)[0]):]))
		if len(fields) != 4 {
			return creds, fmt.Errorf("incomplete credentials: %q", line)
		}
		for i := 0; i < 4 && i < len(fields); i++ {
			v, err := strconv.Atoi(fields[i])
			if err != nil {
				return creds, fmt.Errorf("parse %q: %w", line, err)
			}
			if v < 0 {
				return creds, fmt.Errorf("negative credentials: %q", line)
			}
			dst[i] = v
		}
	}
	if err := sc.Err(); err != nil {
		return creds, err
	}
	if seen != 3 {
		return creds, fmt.Errorf("uid/gid lines missing for pid %d", pid)
	}
	return creds, nil
}

// CgroupOf returns the cgroup lines of a process as recorded in
// /proc/<pid>/cgroup.
func CgroupOf(pid int) (string, error) {
	return (Reader{}).Cgroup(pid)
}

func (r Reader) Cgroup(pid int) (string, error) {
	b, err := r.read(pid, "cgroup")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// MountEntry is one line of the kernel mount table.
type MountEntry struct {
	Source string
	Target string
	FSType string
	// Options are the per-mount options, e.g. rw,relatime.
	Options []string
	// ReadOnly mirrors the ro/rw flag.
	ReadOnly bool
	// SuperOptions are the filesystem-level options.
	SuperOptions []string
}

// Mounts parses /proc/<pid>/mounts, which is the live kernel view of what a
// process can actually see, including mounts the workload made itself.
func Mounts(pid int) ([]MountEntry, error) {
	return (Reader{}).Mounts(pid)
}

func (r Reader) Mounts(pid int) ([]MountEntry, error) {
	b, err := r.read(pid, "mounts")
	if err != nil {
		return nil, err
	}
	var out []MountEntry
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		e := MountEntry{
			Source:       unescapeOctal(fields[0]),
			Target:       unescapeOctal(fields[1]),
			FSType:       fields[2],
			Options:      strings.Split(fields[3], ","),
			SuperOptions: strings.Split(strings.Join(fields[4:], " "), ","),
		}
		e.ReadOnly = contains(e.Options, "ro")
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Targets returns the set of mount targets in a mount table.
func Targets(entries []MountEntry) map[string]MountEntry {
	out := make(map[string]MountEntry, len(entries))
	for _, e := range entries {
		e.Options = append([]string(nil), e.Options...)
		e.SuperOptions = append([]string(nil), e.SuperOptions...)
		out[e.Target] = e
	}
	return out
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// unescapeOctal decodes the \040-style escapes the kernel uses in mount
// tables so paths compare correctly.
func unescapeOctal(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
