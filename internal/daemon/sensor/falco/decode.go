// Package falco consumes the documented Falco JSON file output. Alert output
// is supplemental evidence, never a complete attributable syscall stream.
package falco

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
)

const MaxFrameBytes = 32 << 10
const WitnessRule = "Sady sensor witness"

type Frame struct {
	Rule, Hostname string
	Time           time.Time
	Observation    source.Observation
	Metrics        *Metrics
}
type Metrics struct {
	KernelDrops, OutputDrops, StartNS, BootNS uint64
	Version, Engine                           string
}

func value(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("missing Falco field")
	}
	if raw[0] == '"' {
		var s string
		err := json.Unmarshal(raw, &s)
		return s, err
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return "", err
	}
	return string(number), nil
}
func number(fields map[string]json.RawMessage, key string) (uint64, error) {
	s, err := value(fields[key])
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}
func Decode(data []byte) (Frame, error) {
	var result Frame
	if len(data) > MaxFrameBytes {
		return result, errors.New("Falco frame exceeds byte budget")
	}
	var raw struct {
		Rule         string                     `json:"rule"`
		Hostname     string                     `json:"hostname"`
		Source       string                     `json:"source"`
		Time         time.Time                  `json:"time"`
		OutputFields map[string]json.RawMessage `json:"output_fields"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return result, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return result, errors.New("trailing data after Falco JSON frame")
	}
	if len(raw.Rule) == 0 || len(raw.Rule) > 128 || raw.Time.IsZero() || len(raw.Hostname) == 0 || len(raw.Hostname) > 256 || len(raw.OutputFields) > 256 {
		return result, errors.New("Falco envelope lacks bounded rule, host, time or fields")
	}
	result.Rule, result.Hostname, result.Time = raw.Rule, raw.Hostname, raw.Time
	fields := raw.OutputFields
	text := func(key string) string { var s string; _ = json.Unmarshal(fields[key], &s); return s }
	if raw.Source == "internal" && raw.Rule == "Falco internal: metrics snapshot" {
		var m Metrics
		var err error
		for _, field := range []struct {
			key string
			dst *uint64
		}{
			{"scap.n_drops", &m.KernelDrops}, {"falco.outputs_queue_num_drops", &m.OutputDrops}, {"falco.start_ts", &m.StartNS}, {"falco.host_boot_ts", &m.BootNS},
		} {
			if *field.dst, err = number(fields, field.key); err != nil {
				return result, err
			}
		}
		m.Version, m.Engine = text("falco.version"), text("scap.engine_name")
		parts := strings.Split(m.Version, ".")
		minor := -1
		if len(parts) >= 3 && parts[0] == "0" {
			minor, _ = strconv.Atoi(parts[1])
		}
		if minor < 42 || minor > 45 || len(m.Version) > 64 || m.StartNS == 0 || m.BootNS == 0 || (m.Engine != "modern_ebpf" && m.Engine != "bpf" && m.Engine != "kmod") {
			return result, errors.New("Falco metrics lack verified kernel engine and lifetime fields")
		}
		result.Metrics = &m
		return result, nil
	}
	if raw.Source != "syscall" {
		return result, errors.New("unsupported Falco event source")
	}
	pid, err := number(fields, "proc.pid")
	if err != nil || pid == 0 || pid > 2147483647 {
		return result, errors.New("Falco alert lacks host PID field")
	}
	start, err := number(fields, "proc.pid.ts")
	if err != nil || start == 0 {
		return result, errors.New("Falco alert lacks process epoch start time")
	}
	operation := text("evt.type")
	direction := text("evt.dir")
	// Falco 0.42+ dropped enter events and deprecated evt.dir. Numeric
	// evt.rawres is still required; the live metrics gate verifies the version.
	if direction == "" {
		direction = "result"
	}
	if operation == "" || len(operation) > 128 || direction != ">" && direction != "<" && direction != "result" {
		return result, errors.New("Falco alert lacks syscall type/direction")
	}
	returnValue, err := value(fields["evt.rawres"])
	if err != nil {
		return result, err
	}
	code, err := strconv.ParseInt(returnValue, 10, 64)
	if err != nil {
		return result, errors.New("Falco alert lacks numeric syscall result")
	}
	path := text("fd.name")
	if len(path) > 4096 {
		return result, errors.New("Falco raw path exceeds evidence budget")
	}
	// Falco proc.pid.ts is epoch nanoseconds, not proc start ticks. Conversion
	// would require a calibrated, incarnation-safe clock contract absent here.
	o := source.Observation{Kind: "external.alert", PID: int(pid), SourceTime: raw.Time, RawPath: path, Result: "attempted", Payload: map[string]string{
		"rule": raw.Rule, "syscall": operation, "return": returnValue, "direction": direction, "process_start_epoch_ns": strconv.FormatUint(start, 10),
	}}
	if direction != ">" && code >= 0 {
		o.Result = "succeeded"
	}
	if direction != ">" && (code == -1 || code == -13) {
		o.Result = "denied"
	}
	result.Observation = o
	return result, nil
}
