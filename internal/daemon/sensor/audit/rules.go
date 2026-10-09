package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// Every table has an explicit audit arch, including ia32 and ARM compat.
// Unknown architectures/numbers remain numeric evidence, never native guesses.
var syscalls = map[uint32]map[uint32]string{
	unix.AUDIT_ARCH_X86_64:  {101: "ptrace", 133: "mknod", 155: "pivot_root", 165: "mount", 166: "umount2", 175: "init_module", 246: "kexec_load", 259: "mknodat", 272: "unshare", 298: "perf_event_open", 308: "setns", 311: "process_vm_writev", 313: "finit_module", 321: "bpf"},
	unix.AUDIT_ARCH_I386:    {26: "ptrace", 14: "mknod", 21: "mount", 52: "umount2", 128: "init_module", 217: "pivot_root", 283: "kexec_load", 297: "mknodat", 310: "unshare", 336: "perf_event_open", 346: "setns", 348: "process_vm_writev", 350: "finit_module", 357: "bpf"},
	unix.AUDIT_ARCH_AARCH64: {117: "ptrace", 33: "mknodat", 41: "pivot_root", 40: "mount", 39: "umount2", 105: "init_module", 104: "kexec_load", 97: "unshare", 241: "perf_event_open", 268: "setns", 271: "process_vm_writev", 273: "finit_module", 280: "bpf"},
	unix.AUDIT_ARCH_ARM:     {26: "ptrace", 14: "mknod", 21: "mount", 52: "umount2", 128: "init_module", 218: "pivot_root", 347: "kexec_load", 324: "mknodat", 337: "unshare", 364: "perf_event_open", 375: "setns", 377: "process_vm_writev", 379: "finit_module", 386: "bpf"},
}

func init() {
	// The newer common syscall range has the same numbers on these ABIs.
	for _, table := range syscalls {
		for nr, name := range map[uint32]string{428: "open_tree", 429: "move_mount", 430: "fsopen", 431: "fsconfig", 432: "fsmount", 442: "mount_setattr"} {
			table[nr] = name
		}
	}
}

func syscallName(arch, number uint32) string {
	if arch == unix.AUDIT_ARCH_X86_64 && number&0x40000000 != 0 {
		// x32 has a separate table (including 521 ptrace and 540 vm_writev).
		x32 := map[uint32]string{133: "mknod", 155: "pivot_root", 165: "mount", 166: "umount2", 175: "init_module", 246: "kexec_load", 259: "mknodat", 272: "unshare", 298: "perf_event_open", 308: "setns", 313: "finit_module", 321: "bpf", 521: "ptrace", 540: "process_vm_writev"}
		nr := number &^ 0x40000000
		if name := x32[nr]; name != "" {
			return name
		}
		if nr >= 424 {
			return syscalls[unix.AUDIT_ARCH_X86_64][nr]
		}
		return ""
	}
	return syscalls[arch][number]
}

const ruleBytes = 1040

// Reserve only generated session keys plus the exact emitted rule format.
// A prefix alone is not ownership: operator keys such as sady_operator survive.
var sessionKey = regexp.MustCompile(`^sady_[0-9a-f]{20}$`)

func strandedRule(rule []byte) (bool, error) {
	key, err := ruleKey(rule)
	if err != nil || !sessionKey.MatchString(key) {
		return false, err
	}
	templates, err := ownedRules(key)
	if err != nil {
		return false, err
	}
	return containsRule(templates, rule), nil
}

// Called only under the host-wide management flock, before opening a new
// reader/session. A crashed manager releases that lock when its process exits.
func (a *Adapter) sweep(ctx context.Context, state State) (State, error) {
	var unowned, stranded [][]byte
	for _, rule := range state.Rules {
		owned, err := strandedRule(rule)
		if err != nil {
			return state, err
		}
		if owned {
			stranded = append(stranded, rule)
		} else {
			unowned = append(unowned, rule)
		}
	}
	if len(stranded) == 0 {
		return state, nil
	}
	for _, rule := range stranded {
		if err := a.backend.ChangeRule(ctx, false, rule); err != nil && !errors.Is(err, syscall.ENOENT) {
			return state, fmt.Errorf("remove crash-stranded audit rule before attachment: %w", err)
		}
	}
	current, err := a.backend.Snapshot(ctx)
	if err != nil {
		return current, err
	}
	if rulesDigest(current.Rules) != rulesDigest(unowned) {
		return current, errors.New("audit rule policy changed or stranded rules remain after sweep")
	}
	return current, nil
}

func ruleKey(rule []byte) (string, error) {
	if len(rule) < ruleBytes {
		return "", errors.New("short audit rule")
	}
	count := binary.NativeEndian.Uint32(rule[8:12])
	size := binary.NativeEndian.Uint32(rule[1036:1040])
	if count > 64 || int(size) != len(rule)-ruleBytes {
		return "", errors.New("invalid audit rule fields/buffer")
	}
	buffer := rule[ruleBytes:]
	offset := uint32(0)
	for i := uint32(0); i < count; i++ {
		field := binary.NativeEndian.Uint32(rule[268+i*4:])
		value := binary.NativeEndian.Uint32(rule[524+i*4:])
		// AUDIT_FILTERKEY and supported kernel string-valued fields.
		if field == 210 || field >= 13 && field <= 17 || field >= 19 && field <= 23 || field == 105 || field == 107 || field == 112 {
			if value > uint32(len(buffer))-offset {
				return "", errors.New("audit rule string outside buffer")
			}
			if field == 210 {
				return string(buffer[offset : offset+value]), nil
			}
			offset += value
		}
	}
	return "", nil
}
func rulesDigest(rules [][]byte) [32]byte {
	h := sha256.New()
	for _, rule := range rules {
		var size [4]byte
		binary.NativeEndian.PutUint32(size[:], uint32(len(rule)))
		h.Write(size[:])
		h.Write(rule)
	}
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result
}
func ownedRules(key string) ([][]byte, error) {
	var arches []uint32
	switch runtime.GOARCH {
	case "amd64":
		arches = []uint32{unix.AUDIT_ARCH_X86_64, unix.AUDIT_ARCH_I386}
	case "arm64":
		arches = []uint32{unix.AUDIT_ARCH_AARCH64, unix.AUDIT_ARCH_ARM}
	default:
		return nil, errors.New("managed audit rules support x86_64/ia32 and arm64/ARM only")
	}
	if len(key) > 31 || len(key) < 6 {
		return nil, errors.New("invalid owned audit key")
	}
	var rules [][]byte
	for _, arch := range arches {
		for _, denied := range []uint32{0xffffffff, 0xfffffff3} {
			r := make([]byte, ruleBytes+len(key))
			put := func(offset int, v uint32) { binary.NativeEndian.PutUint32(r[offset:], v) }
			put(0, 4)
			put(4, 2)
			put(8, 3) // exit / always / arch, exit, key
			for nr := range syscalls[arch] {
				word := int(nr / 32)
				value := binary.NativeEndian.Uint32(r[12+word*4:])
				put(12+word*4, value|1<<(nr%32))
			}
			put(268, 11)
			put(524, arch)
			put(780, 0x40000000)
			put(272, 103)
			put(528, denied)
			put(784, 0x40000000)
			put(276, 210)
			put(532, uint32(len(key)))
			put(788, 0x40000000)
			put(1036, uint32(len(key)))
			copy(r[ruleBytes:], key)
			rules = append(rules, r)
		}
	}
	return rules, nil
}
func validatePolicy(rules [][]byte, manage bool) error {
	for _, rule := range rules {
		if _, err := ruleKey(rule); err != nil {
			return err
		}
		if manage && binary.NativeEndian.Uint32(rule[4:8]) == 0 {
			return errors.New("operator audit never/exclude rule present; manage mode will not override it")
		}
	}
	return nil
}
func containsRule(rules [][]byte, wanted []byte) bool {
	for _, rule := range rules {
		if bytes.Equal(rule, wanted) {
			return true
		}
	}
	return false
}
