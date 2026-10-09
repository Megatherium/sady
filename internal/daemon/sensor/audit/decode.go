// Package audit consumes the kernel audit multicast feed without replacing
// auditd. Audit PIDs and auids never establish process incarnation or target.
package audit

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

const (
	userMessage    = 1100
	syscallRecord  = 1300
	configChange   = 1305
	seccompRecord  = 1326
	avcRecord      = 1400
	policyLoad     = 1403
	macStatus      = 1404
	macConfig      = 1405
	MaxRecordBytes = 8970
)

type Message struct {
	Type uint16
	Data []byte
}
type Record struct {
	At     time.Time
	Serial string
	Fields map[string]string
	Body   string
	quoted map[string]bool
}

var header = regexp.MustCompile(`^audit\(([0-9]{1,12})\.([0-9]{1,9}):([0-9]{1,20})\):\s*(.*)$`)
var selinuxDenied = regexp.MustCompile(`^avc:\s+denied\s+\{`)

func Parse(data []byte) (Record, error) {
	var r Record
	if len(data) > MaxRecordBytes {
		return r, errors.New("audit record exceeds byte budget")
	}
	s := strings.TrimSuffix(string(data), "\x00")
	if strings.ContainsRune(s, '\x00') {
		return r, errors.New("embedded NUL in audit record")
	}
	m := header.FindStringSubmatch(s)
	if m == nil {
		return r, errors.New("audit record lacks kernel timestamp/serial")
	}
	seconds, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return r, err
	}
	if _, err := strconv.ParseUint(m[3], 10, 64); err != nil {
		return r, err
	}
	nanos, _ := strconv.ParseInt(m[2]+strings.Repeat("0", 9-len(m[2])), 10, 64)
	r.At, r.Serial, r.Body = time.Unix(seconds, nanos), m[3], m[4]
	r.Fields = make(map[string]string)
	r.quoted = make(map[string]bool)
	for rest, tokens := r.Body, 0; len(rest) != 0; tokens++ {
		if tokens >= 256 {
			return r, errors.New("audit token budget exceeded")
		}
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		n := strings.IndexAny(rest, "= \t")
		if n < 0 {
			break
		}
		if rest[n] != '=' {
			rest = rest[n+1:]
			continue
		}
		key := rest[:n]
		rest = rest[n+1:]
		if len(key) == 0 || len(key) > 64 || len(r.Fields) >= 64 {
			return r, errors.New("audit field budget exceeded")
		}
		if _, duplicate := r.Fields[key]; duplicate {
			return r, fmt.Errorf("duplicate audit field %s", key)
		}
		var value string
		if len(rest) != 0 && (rest[0] == '"' || rest[0] == '\'') {
			r.quoted[key] = true
			quote := rest[0]
			end := strings.IndexByte(rest[1:], quote)
			if end < 0 {
				return r, errors.New("unterminated audit string")
			}
			value, rest = rest[1:1+end], rest[2+end:]
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				return r, errors.New("invalid audit string delimiter")
			}
		} else {
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			value, rest = rest[:end], rest[end:]
		}
		r.Fields[key] = value
	}
	return r, nil
}

func text(value string) string {
	// Only string-valued fields call this: arch, syscall and numeric fields
	// are never guessed to be hex-encoded strings.
	if len(value)%2 == 0 && value != "" {
		if b, err := hex.DecodeString(value); err == nil {
			return string(b)
		}
	}
	return value
}
func Observation(m Message, r Record) (source.Observation, bool, error) {
	o := source.Observation{SourceTime: r.At, SourceEventID: fmt.Sprintf("%d/%d/%s", r.At.UnixNano(), m.Type, r.Serial), Kind: "denial", Result: "denied", Payload: map[string]string{"audit_type": strconv.Itoa(int(m.Type)), "audit_serial": r.Serial}}
	f := r.Fields
	if s := f["pid"]; s != "" {
		pid, err := strconv.ParseInt(s, 10, 32)
		if err != nil || pid <= 0 {
			return o, false, errors.New("invalid audit host PID")
		}
		o.PID = int(pid)
	}
	copyField := func(key string) {
		if value := f[key]; value != "" {
			if !r.quoted[key] && (key == "comm" || key == "exe" || key == "profile" || key == "name") {
				value = text(value)
			}
			if len(value) > 512 {
				value = value[:512]
			}
			o.Payload[key] = value
		}
	}
	for _, key := range []string{"auid", "uid", "comm", "exe", "profile", "name", "scontext", "tcontext", "tclass", "operation", "requested_mask", "denied_mask"} {
		copyField(key)
	}
	switch m.Type {
	case syscallRecord:
		if f["success"] == "yes" {
			return o, false, nil
		}
		result, err := strconv.ParseInt(f["exit"], 10, 64)
		if err != nil || f["success"] != "no" {
			return o, false, errors.New("audit syscall lacks consistent result")
		}
		if result != -1 && result != -13 {
			return o, false, nil
		}
		o.Payload["return"] = f["exit"]
	case seccompRecord:
		code, err := strconv.ParseUint(f["code"], 0, 32)
		if err != nil {
			return o, false, errors.New("seccomp action code missing")
		}
		o.Payload["seccomp_code"] = f["code"]
		// LOG and ALLOW do not mean a syscall was blocked. TRACE/USER_NOTIF
		// require a later tracer/listener result; never label them as denial.
		switch code & 0xffff0000 {
		case 0x00000000, 0x80000000, 0x00030000, 0x00050000:
		default:
			o.Kind, o.Result = "audit.notice", "observed"
		}
	case avcRecord:
		if f["apparmor"] == "DENIED" {
			o.Payload["mechanism"] = "apparmor"
		} else if selinuxDenied.MatchString(r.Body) {
			o.Payload["mechanism"] = "selinux"
			if f["permissive"] == "1" {
				o.Kind, o.Result = "audit.notice", "observed"
			}
		} else {
			return o, false, nil
		}
	default:
		return o, false, nil
	}
	if m.Type == syscallRecord || m.Type == seccompRecord {
		arch, err := strconv.ParseUint(f["arch"], 16, 32)
		if err != nil {
			return o, false, errors.New("audit syscall lacks architecture")
		}
		number, err := strconv.ParseUint(f["syscall"], 10, 32)
		if err != nil {
			return o, false, errors.New("audit syscall lacks number")
		}
		o.Payload["audit_arch"], o.Payload["syscall_number"] = f["arch"], f["syscall"]
		if name := syscallName(uint32(arch), uint32(number)); name != "" {
			o.Payload["syscall"] = name
		}
	}
	// No kernel start ticks, cgroup, namespace or resolved-object evidence is
	// present in these records. Later proc reads must not invent any of them.
	return o, true, nil
}
