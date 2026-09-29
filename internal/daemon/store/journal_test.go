package store

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestStateDirectoryMustBePrivate(t *testing.T) {
	for _, mode := range []os.FileMode{0o755, 0o750, 0o770} {
		dir := privateStateDir(t)
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if j, _, err := Open(dir); j != nil || err == nil {
			t.Fatalf("mode %o accepted: journal=%v err=%v", mode, j, err)
		}
	}
}

func TestWriteFailureLatchesJournalFault(t *testing.T) {
	j, _, err := Open(privateStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	// Simulate an I/O failure without exhausting the host filesystem.
	_ = j.file.Close()
	first := j.Append("test", "cannot write")
	if first == nil || j.Err() != first || j.Append("test", "still faulted") != first {
		t.Fatalf("write error did not latch: first=%v health=%v", first, j.Err())
	}
}

func TestReplayTruncatedTailWithoutLosingCompleteRecords(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"first", "second"} {
		if err := j.Append("test", value); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, journalName)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewRecord("test", "incomplete tail")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := encodeFrame(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(frame[:len(frame)-2]); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	j, recovery, err := Open(dir)
	if err != nil || !recovery.TornTail || len(recovery.Records) != 2 {
		t.Fatalf("torn tail recovery: records=%d torn=%t err=%v", len(recovery.Records), recovery.TornTail, err)
	}
	if err := j.Append("test", "third"); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	j, recovery, err = Open(dir)
	if err != nil || recovery.TornTail || len(recovery.Records) != 3 {
		t.Fatalf("post-recovery replay: records=%d torn=%t err=%v", len(recovery.Records), recovery.TornTail, err)
	}
	_ = j.Close()
}

func TestChecksumCorruptionReturnsValidPrefixAndRefusesWriter(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Append("test", "first")
	_ = j.Append("test", "second")
	_ = j.Close()
	path := filepath.Join(dir, journalName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second := 12 + int(binary.BigEndian.Uint32(raw[:4]))
	raw[second+9] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	j, recovery, err := Open(dir)
	if j != nil || err == nil || !strings.Contains(err.Error(), "checksum") || len(recovery.Records) != 1 {
		t.Fatalf("corrupt tail was accepted: journal=%v records=%d err=%v", j, len(recovery.Records), err)
	}
}

func TestCorruptLengthCannotBeMistakenForTornTail(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"committed first", "committed second"} {
		if err := j.Append("test", value); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()
	path := filepath.Join(dir, journalName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second := 12 + int(binary.BigEndian.Uint32(raw[:4]))
	binary.BigEndian.PutUint32(raw[second:second+4], 1<<19)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	j, recovery, err := Open(dir)
	if j != nil || err == nil || !strings.Contains(err.Error(), "header checksum") || recovery.TornTail || len(recovery.Records) != 1 {
		t.Fatalf("damaged length was treated as incomplete write: records=%d torn=%t err=%v", len(recovery.Records), recovery.TornTail, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || len(after) != len(raw) {
		t.Fatalf("corrupt journal was truncated: before=%d after=%d err=%v", len(raw), len(after), err)
	}
}

func TestOnlyOneJournalWriter(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, _, err := Open(dir); second != nil || err == nil {
		t.Fatalf("second writer acquired journal: journal=%v err=%v", second, err)
	}
	_ = j.Close()
	second, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = second.Close()
}

func TestCompactionKeepsWriterLockAndSupportsFurtherAppends(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.Append("test", "old state"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"first snapshot", "second snapshot"} {
		record, err := NewRecord("test", value)
		if err != nil {
			t.Fatal(err)
		}
		if err := j.Compact([]Record{record}); err != nil {
			t.Fatal(err)
		}
		if second, _, err := Open(dir); second != nil || err == nil {
			t.Fatalf("compaction lost single-writer lock: journal=%v err=%v", second, err)
		}
		if err := j.Append("test", "after snapshot"); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, recovery, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(recovery.Records) != 2 {
		t.Fatalf("compacted journal has %d records, want snapshot plus append", len(recovery.Records))
	}
	var value string
	if err := json.Unmarshal(recovery.Records[0].Data, &value); err != nil || value != "second snapshot" {
		t.Fatalf("wrong compaction snapshot: value=%q err=%v", value, err)
	}
}

func TestUnpublishedCompactionDoesNotReplaceValidJournal(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append("test", "committed state"); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	// Simulate a crash while writing a replacement, before the atomic rename.
	if err := os.WriteFile(filepath.Join(dir, compactName), []byte("incomplete snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	j, recovery, err := Open(dir)
	if err != nil || recovery.TornTail || len(recovery.Records) != 1 {
		t.Fatalf("unpublished compaction replaced state: records=%d err=%v", len(recovery.Records), err)
	}
	defer j.Close()
	if _, err := os.Stat(filepath.Join(dir, compactName)); !os.IsNotExist(err) {
		t.Fatalf("stale compaction file remains: %v", err)
	}
}

func TestFailedCompactionLeavesPreviousJournalUsable(t *testing.T) {
	dir := privateStateDir(t)
	j, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append("test", "before failure"); err != nil {
		t.Fatal(err)
	}
	if err := j.Compact([]Record{{Version: 99, Kind: "test"}}); err == nil {
		t.Fatal("invalid snapshot was accepted")
	}
	if err := j.Append("test", "after failure"); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	j, recovery, err := Open(dir)
	if err != nil || len(recovery.Records) != 2 {
		t.Fatalf("failed compaction damaged state: records=%d err=%v", len(recovery.Records), err)
	}
	_ = j.Close()
}

func TestStateFilesCannotBeSymlinks(t *testing.T) {
	for _, name := range []string{journalName, lockName} {
		t.Run(name, func(t *testing.T) {
			dir := privateStateDir(t)
			other := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(other, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if j, _, err := Open(dir); j != nil || err == nil {
				t.Fatalf("symlink state file was accepted: journal=%v err=%v", j, err)
			}
		})
	}
}
