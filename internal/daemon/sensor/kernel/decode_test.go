package kernel

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func sampleRecord() Record {
	return Record{Version: 1, Kind: 1, Boot: 100000000000, Start: 12345000000, ParentStart: 10000000000, Cgroup: 1234, Namespaces: [7]uint64{1000, 1001, 1002, 1003, 1004, 1005, 1006}, PID: 100, Parent: 90}
}

func TestCompletedObjectOpenSeparatesAttemptAndSuccess(t *testing.T) {
	r := sampleRecord()
	r.Kind = 6
	r.Device = 8 << 20
	r.Inode = 99
	_, o, err := Decode(bytesOf(t, r), ClockSample{BootNS: r.Boot, Wall: time.Now()})
	if err != nil || o.Result != "succeeded" || o.Kind != "operation" || o.Payload["hook"] != "vfs_open" || o.PIDStartTicks == 0 || o.ObjectInode != 99 {
		t.Fatalf("completed inode evidence: %+v %v", o, err)
	}
	r.Return = -1
	if _, _, err := Decode(bytesOf(t, r), ClockSample{BootNS: r.Boot, Wall: time.Now()}); err == nil {
		t.Fatal("failed open accepted as successful object access")
	}
}
func bytesOf(t *testing.T, r Record) []byte {
	t.Helper()
	b, err := binary.Append(nil, binary.LittleEndian, r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestKernelRecordCapturesIncarnationNamespacesAndResultScope(t *testing.T) {
	clock := ClockSample{BootNS: 100000000000, Wall: time.Now()}
	r := sampleRecord()
	_, o, err := Decode(bytesOf(t, r), clock)
	if err != nil || o.PIDStartTicks != 1234 || o.ParentStartTicks != 1000 || o.CgroupID != 1234 || o.NamespaceIDs["pid"] != 1001 || !o.SourceTime.Equal(clock.Wall) {
		t.Fatalf("invalid fork: %+v %v", o, err)
	}
	r.Kind = 4
	r.Syscall = 308
	r.Return = -13
	_, o, err = Decode(bytesOf(t, r), clock)
	if err != nil || o.Kind != "denial" || o.Result != "denied" || o.Payload["syscall"] != "setns" {
		t.Fatalf("invalid denial: %+v %v", o, err)
	}
	r.Return = -9
	_, o, err = Decode(bytesOf(t, r), clock)
	if err != nil || o.Result != "attempted" {
		t.Fatalf("failed setns became successful: %+v %v", o, err)
	}
	r.Kind = 5
	r.Inode = 444
	r.Device = 8<<20 | 1234
	_, o, err = Decode(bytesOf(t, r), clock)
	if err != nil || o.ObjectDevice != unix.Mkdev(8, 1234) || o.ObjectInode != 444 || o.RawPath != "" || o.Result != "attempted" {
		t.Fatalf("hook entry invented successful access: %+v %v", o, err)
	}
	r.Kind = 3
	r.Cgroup = 0
	r.Namespaces = [7]uint64{}
	_, o, err = Decode(bytesOf(t, r), clock)
	if err != nil || len(o.NamespaceIDs) != 0 || o.Kind != "process.exit" {
		t.Fatalf("exit invented unavailable fields: %+v %v", o, err)
	}
}
func TestKernelRequiredFieldLossRejectsRatherThanBackfills(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Record)
	}{
		{"version", func(r *Record) { r.Version = 2 }}, {"pid", func(r *Record) { r.PID = 0 }}, {"start", func(r *Record) { r.Start = 0 }},
		{"parent", func(r *Record) { r.ParentStart = 0 }}, {"cgroup", func(r *Record) { r.Cgroup = 0 }}, {"active namespace", func(r *Record) { r.Namespaces[1] = 0 }},
		{"future birth", func(r *Record) { r.Start = r.Boot + 1 }}, {"syscall", func(r *Record) { r.Kind = 4; r.Syscall = 999 }},
		{"object", func(r *Record) { r.Kind = 5; r.Device = 0; r.Inode = 555 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleRecord()
			tc.change(&r)
			if _, _, err := Decode(bytesOf(t, r), ClockSample{BootNS: r.Boot, Wall: time.Now()}); err == nil {
				t.Fatal("missing evidence accepted")
			}
		})
	}
	if _, _, err := Decode(make([]byte, RecordBytes+1), ClockSample{}); err == nil {
		t.Fatal("oversized frame accepted")
	}
}
