package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"golang.org/x/sys/unix"
)

const RecordBytes = 144
const ticksPerSecond = 100 // Linux x86_64 USER_HZ, not CONFIG_HZ

type ClockSample struct {
	BootNS uint64
	Wall   time.Time
}

// Record is the fixed, versioned ring ABI. Start fields are captured task
// start_boottime in nanoseconds; they are never filled from a later proc read.
type Record struct {
	Version, Kind, Boot, Start, ParentStart, Cgroup uint64
	Namespaces                                      [7]uint64
	Inode, Device                                   uint64
	Syscall, Return                                 int64
	PID, Parent                                     uint32
}

var namespaceNames = []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"}

// Native x86_64 operation subset. Compat traffic disarms the native source
// rather than applying these numbers to ia32/x32 events.
var syscallNames = map[int64]string{
	39: "getpid", 101: "ptrace", 155: "pivot_root", 165: "mount", 166: "umount2", 133: "mknod",
	175: "init_module", 246: "kexec_load", 272: "unshare", 298: "perf_event_open", 308: "setns",
	311: "process_vm_writev", 313: "finit_module", 321: "bpf", 259: "mknodat",
	428: "open_tree", 429: "move_mount", 430: "fsopen", 431: "fsconfig", 432: "fsmount", 442: "mount_setattr",
}

func Decode(data []byte, clock ClockSample) (Record, source.Observation, error) {
	var r Record
	var o source.Observation
	if len(data) != RecordBytes {
		return r, o, errors.New("invalid kernel record length")
	}
	if _, err := binary.Decode(data, binary.LittleEndian, &r); err != nil {
		return r, o, err
	}
	if r.Version != 1 || r.Kind < 1 || r.Kind > 6 || r.PID == 0 || r.PID > math.MaxInt32 || r.Start/10000000 == 0 || r.Boot == 0 || r.Start > r.Boot || clock.BootNS == 0 || clock.Wall.IsZero() {
		return r, o, errors.New("kernel record lacks versioned incarnation or clock evidence")
	}
	if r.Boot > math.MaxInt64 || clock.BootNS > math.MaxInt64 {
		return r, o, errors.New("kernel clock outside supported range")
	}
	o = source.Observation{PID: int(r.PID), PIDStartTicks: r.Start / 10000000, Result: "observed", CgroupID: r.Cgroup, SourceTime: clock.Wall.Add(time.Duration(int64(r.Boot) - int64(clock.BootNS)))}
	o.SourceEventID = fmt.Sprintf("%d/%d/%d/%d", r.Boot, r.PID, r.Kind, r.Syscall)
	if r.Kind != 3 || r.Cgroup != 0 {
		if r.Cgroup == 0 {
			return r, o, errors.New("kernel record lacks cgroup identity")
		}
		o.NamespaceIDs = make(map[string]uint64, len(namespaceNames))
		for i, name := range namespaceNames {
			if r.Namespaces[i] == 0 {
				return r, o, errors.New("kernel record lacks namespace identity")
			}
			o.NamespaceIDs[name] = r.Namespaces[i]
		}
	}
	switch r.Kind {
	case 1:
		if r.Parent == 0 || r.Parent > math.MaxInt32 || r.ParentStart/10000000 == 0 || r.ParentStart > r.Boot {
			return r, o, errors.New("fork lacks parent incarnation")
		}
		o.Kind = "process.fork"
		o.ParentPID = int(r.Parent)
		o.ParentStartTicks = r.ParentStart / 10000000
	case 2:
		o.Kind = "process.exec"
	case 3:
		o.Kind = "process.exit"
	case 4:
		operation, ok := syscallNames[r.Syscall]
		if !ok {
			return r, o, errors.New("unsupported native syscall record")
		}
		o.Kind = "operation"
		o.Result = "succeeded"
		o.Payload = map[string]string{"syscall": operation, "return": strconv.FormatInt(r.Return, 10), "abi": "x86_64"}
		if r.Return < 0 {
			o.Result = "attempted"
		}
		if r.Return == -1 || r.Return == -13 {
			o.Kind = "denial"
			o.Result = "denied"
		}
	case 5, 6:
		if r.Inode == 0 || r.Device == 0 || r.Device > math.MaxUint32 {
			return r, o, errors.New("object hook lacks resolved device/inode")
		}
		o.Kind = "operation"
		o.Result = "attempted"
		o.ObjectInode = r.Inode
		// Kernel dev_t uses 12 major + 20 minor bits. stat(2) uses new_encode_dev.
		o.ObjectDevice = unix.Mkdev(uint32(r.Device)>>20, uint32(r.Device)&0xfffff)
		o.Payload = map[string]string{"operation": "open", "hook": "security_file_open", "result_scope": "hook_entry"}
		if r.Kind == 6 {
			if r.Return != 0 {
				return r, o, errors.New("completed-open record has inconsistent return")
			}
			o.Result = "succeeded"
			o.Payload["hook"], o.Payload["result_scope"] = "vfs_open", "completed_open"
		}
	}
	return r, o, nil
}
