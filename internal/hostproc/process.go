package hostproc

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Process is a census hint; callers recheck identity around additional reads.
type Process struct {
	Identity Identity
	Cgroup   string
}

// CgroupObjectID measures a v2 cgroup's kernfs inode in the host hierarchy.
// A raw event ID alone is never target evidence; adapters must validate their
// cgroup-ID semantics before claiming that field. v1 has multiple hierarchies.
func (Reader) CgroupObjectID(raw string) (uint64, error) {
	if strconv.IntSize < 64 {
		return 0, fmt.Errorf("full cgroup object IDs require a validated 64-bit host")
	}
	var cg string
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "0::") {
			cg = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if cg == "" || !strings.HasPrefix(cg, "/") || path.Clean(cg) != cg {
		return 0, fmt.Errorf("no canonical cgroup v2 path")
	}
	name := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cg, "/"))
	info, err := os.Stat(name)
	if err != nil {
		return 0, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(name, &fs); err != nil || fs.Type != 0x63677270 {
		return 0, fmt.Errorf("cgroup path is not on a measured v2 filesystem")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return 0, fmt.Errorf("cgroup object unavailable")
	}
	return stat.Ino, nil
}
func NamespaceIDs(links map[string]string) map[string]uint64 {
	out := make(map[string]uint64, len(links))
	for name, link := range links {
		start := strings.LastIndex(link, "[")
		if start < 0 || !strings.HasSuffix(link, "]") {
			continue
		}
		id, err := strconv.ParseUint(link[start+1:len(link)-1], 10, 64)
		if err == nil && id != 0 {
			out[name] = id
		}
	}
	return out
}
