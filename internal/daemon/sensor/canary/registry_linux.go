// Package canary owns harmless host file objects and independent mount-view
// measurements. Raw event paths or payload claims never supply object proof.
package canary

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sloth/sady/internal/hostproc"
	"golang.org/x/sys/unix"
)

const MaxDirectories = 16
const ViewFreshFor = 5 * time.Second
const maxMountBytes = 1 << 20

type Object struct{ Device, Inode uint64 }
type file struct {
	Object
	path, name, fsPath string
	dir, fd            int
	expires            time.Time
}
type registry struct {
	dirs  []int
	paths []string
	files []*file
	owner uint32
}

var generatedName = regexp.MustCompile(`^sady-canary-[0-9a-f]{32}$`)
var errRegistryIntegrity = errors.New("canary registry integrity check failed")
var errTargetVisible = errors.New("canary absence contradicted by target mount view")

func newRegistry(paths []string, owner uint32) (*registry, error) {
	if len(paths) == 0 || len(paths) > MaxDirectories {
		return nil, errors.New("canaries require 1..16 host directories")
	}
	r := &registry{owner: owner}
	paths = append([]string(nil), paths...)
	sort.Strings(paths)
	for i, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || i > 0 && path == paths[i-1] {
			r.close()
			return nil, errors.New("canary directories must be unique clean absolute paths")
		}
		parent, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
		if err != nil {
			r.close()
			return nil, fmt.Errorf("open canary directory without symlinks: %w", err)
		}
		var st unix.Stat_t
		err = unix.Fstat(parent, &st)
		if err == nil && (st.Uid != owner || st.Mode&0022 != 0) {
			err = errors.New("canary parent must be root-owned and not group/world writable")
		}
		if err == nil {
			var fs unix.Statfs_t
			err = unix.Fstatfs(parent, &fs)
			if err == nil && fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.XFS_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC && fs.Type != unix.TMPFS_MAGIC && fs.Type != unix.OVERLAYFS_SUPER_MAGIC {
				err = errors.New("canaries require a supported local filesystem (ext4/xfs/btrfs/tmpfs/overlay)")
			}
		}
		if err == nil {
			err = unix.Mkdirat(parent, "sady-canaries", 0700)
			if errors.Is(err, unix.EEXIST) {
				err = nil
			}
		}
		var dir int
		if err == nil {
			dir, err = unix.Openat(parent, "sady-canaries", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		}
		unix.Close(parent)
		if err != nil {
			r.close()
			return nil, err
		}
		if err = unix.Fstat(dir, &st); err == nil && (st.Uid != owner || st.Mode&0777 != 0700) {
			err = errors.New("sady-canaries must be a root-owned mode-0700 directory")
		}
		if err == nil {
			err = unix.Flock(dir, unix.LOCK_EX|unix.LOCK_NB)
		}
		if err != nil {
			unix.Close(dir)
			r.close()
			return nil, fmt.Errorf("lock trusted canary directory: %w", err)
		}
		r.dirs = append(r.dirs, dir)
		r.paths = append(r.paths, filepath.Join(path, "sady-canaries"))
		if err := r.sweep(dir); err != nil {
			r.close()
			return nil, err
		}
	}
	return r, nil
}

func (r *registry) sweep(dir int) error {
	dup, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dup), "canary directory")
	defer f.Close()
	entries, err := f.ReadDir(257)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 256 {
		return errors.New("canary directory exceeds retention/sweep budget")
	}
	for _, entry := range entries {
		if !generatedName.MatchString(entry.Name()) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dir, entry.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if validFile(st, r.owner) {
			if err := unix.Unlinkat(dir, entry.Name(), 0); err != nil {
				return err
			}
		}
	}
	return nil
}
func validFile(st unix.Stat_t, owner uint32) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0777 == 0600 && st.Uid == owner && st.Size == 0 && st.Nlink == 1
}
func (r *registry) create(ctx context.Context) ([]*file, error) {
	var created []*file
	for i, dir := range r.dirs {
		if err := ctx.Err(); err != nil {
			r.remove(created)
			return nil, err
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			r.remove(created)
			return nil, err
		}
		name := "sady-canary-" + hex.EncodeToString(nonce[:])
		fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			r.remove(created)
			return nil, err
		}
		f := &file{dir: dir, fd: fd, name: name, path: filepath.Join(r.paths[i], name)}
		created = append(created, f)
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		if err == nil && !validFile(st, r.owner) {
			err = errors.New("created canary has unsafe ownership or links")
		}
		f.Object = Object{st.Dev, st.Ino}
		if err == nil {
			f.fsPath, err = filesystemPath(fd, f.path)
		}
		if err != nil {
			r.remove(created)
			return nil, err
		}
	}
	return created, nil
}
func (r *registry) check() (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%w: %v", errRegistryIntegrity, err)
		}
	}()
	for i, dir := range r.dirs {
		var held, named unix.Stat_t
		if err := unix.Fstat(dir, &held); err != nil {
			return err
		}
		// Ensure renaming/replacing a directory cannot redirect later writes.
		fd, err := unix.Openat2(unix.AT_FDCWD, r.paths[i], &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
		if err != nil {
			return err
		}
		err = unix.Fstat(fd, &named)
		unix.Close(fd)
		if err != nil {
			return err
		}
		if held.Dev != named.Dev || held.Ino != named.Ino || held.Uid != r.owner || held.Mode&0777 != 0700 {
			return errors.New("canary directory identity/permissions changed")
		}
	}
	for _, f := range r.files {
		var st unix.Stat_t
		if err := unix.Fstatat(f.dir, f.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fmt.Errorf("canary deleted or renamed: %w", err)
		}
		if !validFile(st, r.owner) || st.Dev != f.Device || st.Ino != f.Inode {
			return errors.New("canary object, contents, permissions or links changed")
		}
	}
	return nil
}
func (r *registry) remove(files []*file) error {
	var errs []error
	for _, f := range files {
		var st unix.Stat_t
		err := unix.Fstatat(f.dir, f.name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil && st.Dev == f.Device && st.Ino == f.Inode && st.Mode&unix.S_IFMT == unix.S_IFREG {
			errs = append(errs, unix.Unlinkat(f.dir, f.name, 0))
		} else if err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
		}
		errs = append(errs, unix.Close(f.fd))
	}
	return errors.Join(errs...)
}
func (r *registry) close() error {
	err := r.remove(r.files)
	r.files = nil
	for _, dir := range r.dirs {
		err = errors.Join(err, unix.Close(dir))
	}
	r.dirs = nil
	return err
}

type mount struct {
	id                 uint64
	device             uint64
	root, target, kind string
}

func mountTable(raw []byte) ([]mount, error) {
	if len(raw) == 0 || len(raw) > maxMountBytes {
		return nil, errors.New("mount table byte budget exceeded or empty")
	}
	var mounts []mount
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		parts := strings.Split(line, " - ")
		if len(parts) != 2 {
			return nil, errors.New("malformed mountinfo separator")
		}
		fields, fs := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(fields) < 6 || len(fs) < 3 || len(mounts) >= 4096 {
			return nil, errors.New("malformed or over-budget mountinfo")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		dev := strings.Split(fields[2], ":")
		if err != nil || id == 0 || len(dev) != 2 {
			return nil, errors.New("invalid mountinfo identity")
		}
		major, e1 := strconv.ParseUint(dev[0], 10, 32)
		minor, e2 := strconv.ParseUint(dev[1], 10, 32)
		if e1 != nil || e2 != nil {
			return nil, errors.New("invalid mountinfo device")
		}
		decode := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
		root, target := decode.Replace(fields[3]), decode.Replace(fields[4])
		if !filepath.IsAbs(root) || filepath.Clean(root) != root || !filepath.IsAbs(target) || filepath.Clean(target) != target {
			return nil, errors.New("non-canonical mountinfo path")
		}
		mounts = append(mounts, mount{id, unix.Mkdev(uint32(major), uint32(minor)), root, target, fs[0]})
	}
	return mounts, nil
}
func boundedRead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxMountBytes+1))
	if len(raw) > maxMountBytes {
		return nil, errors.New("proc view exceeds byte budget")
	}
	return raw, err
}
func filesystemPath(fd int, path string) (string, error) {
	var stat unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &stat); err != nil {
		return "", err
	}
	if stat.Mask&unix.STATX_MNT_ID == 0 {
		return "", errors.New("canary filesystem mount ID unavailable")
	}
	raw, err := boundedRead("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	ms, err := mountTable(raw)
	if err != nil {
		return "", err
	}
	for _, m := range ms {
		if m.id == stat.Mnt_id {
			rel, err := filepath.Rel(m.target, path)
			if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
				return "", errors.New("canary lies outside its measured host mount")
			}
			return filepath.Join(m.root, rel), nil
		}
	}
	return "", errors.New("canary host mount missing from mountinfo")
}
func within(path, root string) bool {
	return root == "/" || path == root || strings.HasPrefix(path, root+"/")
}
func absent(files []*file, ms []mount, hostProcDev uint64) error {
	for _, m := range ms {
		if m.kind == "proc" && m.device == hostProcDev {
			return errors.New("target mount view exposes host procfs aliases")
		}
		for _, f := range files {
			if m.device == f.Device && within(f.fsPath, m.root) {
				return errors.New("canary filesystem object may be visible through target mount or bind alias")
			}
		}
	}
	return nil
}
func (r *registry) view(ctx context.Context, init hostproc.Identity) error {
	if init.PID <= 0 || init.StartTicks == 0 {
		return errors.New("canary absence needs an independently anchored init incarnation")
	}
	if err := r.check(); err != nil {
		return err
	}
	reader := hostproc.Reader{}
	before, err := reader.Identity(init.PID)
	if err != nil || !before.Same(init) {
		return errors.New("target incarnation unavailable or changed")
	}
	nsPath := fmt.Sprintf("/proc/%d/ns/mnt", init.PID)
	ns, err := os.Readlink(nsPath)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/proc/%d/mountinfo", init.PID)
	raw, err := boundedRead(path)
	if err != nil {
		return err
	}
	ms, err := mountTable(raw)
	if err != nil {
		return err
	}
	var proc unix.Stat_t
	if err := unix.Stat("/proc", &proc); err != nil {
		return err
	}
	absenceErr := absent(r.files, ms, proc.Dev)
	if err := ctx.Err(); err != nil {
		return err
	}
	again, err := boundedRead(path)
	if err != nil || !bytes.Equal(raw, again) {
		return errors.New("target mount table changed during canary absence check")
	}
	nsAfter, err := os.Readlink(nsPath)
	if err != nil || nsAfter != ns {
		return errors.New("target mount namespace changed during canary absence check")
	}
	after, err := reader.Identity(init.PID)
	if err != nil || !after.Same(init) {
		return errors.New("target incarnation changed during canary absence check")
	}
	if err := r.check(); err != nil {
		return err
	}
	if absenceErr != nil {
		return fmt.Errorf("%w: %v", errTargetVisible, absenceErr)
	}
	return nil
}
