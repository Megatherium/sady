package hostproc

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Reader reads a host procfs. Root is injectable for recorded fixtures; an
// empty Root means /proc. Reads and census size are bounded, without spawning
// a goroutine per syscall. Callers check their deadline between kernel reads.
type Reader struct{ Root string }

func (r Reader) root() string {
	if r.Root != "" {
		return r.Root
	}
	return "/proc"
}

const MaxProcBytes = 1 << 20
const MaxCensusTasks = 32768

func (r Reader) read(pid int, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(r.root(), strconv.Itoa(pid), name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxProcBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxProcBytes {
		return nil, fmt.Errorf("proc %s exceeds read limit", name)
	}
	return b, nil
}

// Identity is a host task identity within one host boot. PPID is a census
// hint, never sufficient by itself to authorize a containment action.
type Identity struct {
	PID        int    `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
	PPID       int    `json:"ppid"`
}

func (i Identity) Same(other Identity) bool {
	return i.PID == other.PID && i.StartTicks == other.StartTicks && i.StartTicks != 0
}
func (r Reader) Identity(pid int) (Identity, error) {
	b, err := r.read(pid, "stat")
	if err != nil {
		return Identity{}, err
	}
	// comm is parenthesized and may contain spaces and ')' characters.
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return Identity{}, fmt.Errorf("invalid proc stat for %d", pid)
	}
	begin := strings.IndexByte(string(b), '(')
	if begin < 0 || begin > end {
		return Identity{}, fmt.Errorf("invalid proc comm")
	}
	prefix := strings.Fields(string(b[:begin]))
	if len(prefix) != 1 || prefix[0] != strconv.Itoa(pid) {
		return Identity{}, fmt.Errorf("proc stat PID mismatch")
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 {
		return Identity{}, fmt.Errorf("short proc stat for %d", pid)
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil || ppid < 0 {
		return Identity{}, fmt.Errorf("invalid proc parent")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return Identity{}, fmt.Errorf("invalid proc start time")
	}
	return Identity{PID: pid, StartTicks: ticks, PPID: ppid}, nil
}

// TaskPIDs includes threads, whose namespaces/credentials may differ from the
// thread group leader. A missing task directory makes the census incomplete.
func (r Reader) TaskPIDs(ctx context.Context) ([]int, error) {
	f, err := os.Open(r.root())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ids := map[int]struct{}{}
	var firstErr error
	for {
		if err := ctx.Err(); err != nil {
			return sortedPIDs(ids), err
		}
		entries, err := f.ReadDir(128)
		for _, e := range entries {
			pid, parseErr := strconv.Atoi(e.Name())
			if parseErr != nil || pid <= 0 {
				continue
			}
			ids[pid] = struct{}{}
			if len(ids) > MaxCensusTasks {
				return sortedPIDs(ids), fmt.Errorf("proc census task limit reached")
			}
			tf, openErr := os.Open(filepath.Join(r.root(), e.Name(), "task"))
			if openErr != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("task census for %d: %w", pid, openErr)
				}
				continue
			}
			for {
				tasks, readErr := tf.ReadDir(128)
				for _, t := range tasks {
					if tid, err := strconv.Atoi(t.Name()); err == nil && tid > 0 {
						ids[tid] = struct{}{}
					}
				}
				if len(ids) > MaxCensusTasks {
					tf.Close()
					return sortedPIDs(ids), fmt.Errorf("proc census task limit reached")
				}
				if ctx.Err() != nil {
					tf.Close()
					return sortedPIDs(ids), ctx.Err()
				}
				if readErr != nil {
					if readErr != io.EOF && firstErr == nil {
						firstErr = readErr
					}
					break
				}
			}
			tf.Close()
		}
		if err != nil {
			if err != io.EOF && firstErr == nil {
				firstErr = err
			}
			break
		}
	}
	return sortedPIDs(ids), firstErr
}
func sortedPIDs(ids map[int]struct{}) []int {
	out := make([]int, 0, len(ids))
	for pid := range ids {
		out = append(out, pid)
	}
	sort.Ints(out)
	return out
}

// UIDMap returns a canonical, validated mapping in the reader's user
// namespace. The daemon/monitor must run in the host user namespace.
func (r Reader) UIDMap(pid int) (string, error) {
	b, err := r.read(pid, "uid_map")
	if err != nil {
		return "", err
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			return "", fmt.Errorf("invalid uid map")
		}
		var n [3]uint64
		for i := range f {
			n[i], err = strconv.ParseUint(f[i], 10, 32)
			if err != nil {
				return "", fmt.Errorf("invalid uid map: %w", err)
			}
		}
		if n[2] == 0 || n[0]+n[2] > (1<<32) || n[1]+n[2] > (1<<32) {
			return "", fmt.Errorf("invalid uid map range")
		}
		lines = append(lines, fmt.Sprintf("%d %d %d", n[0], n[1], n[2]))
	}
	if len(lines) == 0 {
		return "", fmt.Errorf("empty uid map")
	}
	return strings.Join(lines, "\n"), nil
}

// InCgroup requires a non-root, exact controller path or its subtree. Raw
// string prefixes (e.g. agent versus agent-other) are never membership proof.
func InCgroup(raw, reference string) bool {
	matched := 0
	for _, ref := range strings.Split(reference, "\n") {
		q := strings.SplitN(ref, ":", 3)
		if len(q) != 3 {
			return false
		}
		path := strings.TrimSuffix(q[2], "/")
		if path == "" {
			continue
		}
		found := false
		for _, line := range strings.Split(raw, "\n") {
			f := strings.SplitN(line, ":", 3)
			if len(f) == 3 && f[0] == q[0] && f[1] == q[1] && (f[2] == path || strings.HasPrefix(f[2], path+"/")) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		matched++
	}
	return matched > 0
}
func HasCgroupPath(raw, path string) bool {
	if path == "" || path == "/" {
		return false
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) == 3 && f[2] == path {
			return true
		}
	}
	return false
}
