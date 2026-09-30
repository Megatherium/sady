// Package store owns the daemon's single-writer, crash-recoverable state journal.
package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const maxFrame = 1 << 20
const journalName = "state.journal"
const lockName = "state.lock"
const compactName = "state.journal.next"
const journalVersion = 1

var checksum = crc32.MakeTable(crc32.Castagnoli)

type Record struct {
	Version int             `json:"version"`
	Kind    string          `json:"kind"`
	Data    json.RawMessage `json:"data"`
}

func NewRecord(kind string, value any) (Record, error) {
	if kind == "" {
		return Record{}, errors.New("journal record kind is required")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return Record{}, err
	}
	return Record{Version: journalVersion, Kind: kind, Data: data}, nil
}

type Recovery struct {
	Records  []Record
	TornTail bool
}

type Journal struct {
	mu      sync.Mutex
	file    *os.File
	lock    *os.File
	path    string
	faulted error
}

// Open locks the journal for one daemon process and replays complete frames.
// A truncated final frame is discarded with TornTail set. A checksum or JSON
// failure prevents startup instead of treating an unknown suffix as clean.
func Open(dir string) (*Journal, Recovery, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, Recovery{}, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, Recovery{}, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
		return nil, Recovery{}, fmt.Errorf("state directory %s must belong to the daemon user and have no group/other permissions", dir)
	}
	path := filepath.Join(dir, journalName)
	lock, err := openPrivateFile(filepath.Join(dir, lockName))
	if err != nil {
		return nil, Recovery{}, err
	}
	var recovered Recovery
	var f *os.File
	closeOnError := func(err error) (*Journal, Recovery, error) {
		if f != nil {
			_ = f.Close()
		}
		_ = lock.Close()
		return nil, recovered, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return closeOnError(fmt.Errorf("lock journal: %w", err))
	}
	if err := os.Remove(filepath.Join(dir, compactName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return closeOnError(err)
	}
	f, err = openPrivateFile(path)
	if err != nil {
		return closeOnError(err)
	}
	if err := syncDirectory(dir); err != nil {
		return closeOnError(err)
	}
	if err := syncDirectory(filepath.Dir(dir)); err != nil {
		return closeOnError(err)
	}
	var offset int64
	for {
		var header [8]byte
		_, err := io.ReadFull(f, header[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			recovered.TornTail = true
			break
		}
		if err != nil {
			return closeOnError(err)
		}
		if crc32.Checksum(header[:4], checksum) != binary.BigEndian.Uint32(header[4:]) {
			return closeOnError(fmt.Errorf("journal header checksum mismatch at byte %d", offset))
		}
		size := binary.BigEndian.Uint32(header[:4])
		if size == 0 || size > maxFrame {
			return closeOnError(fmt.Errorf("journal corrupt frame length at byte %d", offset))
		}
		payload := make([]byte, int(size)+4)
		if _, err := io.ReadFull(f, payload); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			recovered.TornTail = true
			break
		} else if err != nil {
			return closeOnError(err)
		}
		want := binary.BigEndian.Uint32(payload[size:])
		if crc32.Checksum(payload[:size], checksum) != want {
			return closeOnError(fmt.Errorf("journal checksum mismatch at byte %d", offset))
		}
		var record Record
		if err := json.Unmarshal(payload[:size], &record); err != nil || record.Version != journalVersion || record.Kind == "" {
			return closeOnError(fmt.Errorf("journal invalid record at byte %d", offset))
		}
		recovered.Records = append(recovered.Records, record)
		offset += int64(12 + size)
	}
	if recovered.TornTail {
		if err := f.Truncate(offset); err != nil {
			return closeOnError(err)
		}
		if err := f.Sync(); err != nil {
			return closeOnError(err)
		}
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return closeOnError(err)
	}
	return &Journal{file: f, lock: lock, path: path}, recovered, nil
}

// Append syncs each state transition before its caller publishes the result.
// After any write or sync failure the writer stops; a restart must inspect it.
func (j *Journal) Append(kind string, value any) error {
	record, err := NewRecord(kind, value)
	if err != nil {
		return err
	}
	return j.AppendBatch([]Record{record})
}

// AppendBatch syncs complete frames together. Callers publish no member until
// it succeeds; replay can recover a complete prefix after interruption.
func (j *Journal) AppendBatch(records []Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted != nil {
		return j.faulted
	}
	if j.file == nil {
		return errors.New("journal is closed")
	}
	frames := make([][]byte, len(records))
	for i, record := range records {
		frame, err := encodeFrame(record)
		if err != nil {
			return err
		}
		frames[i] = frame
	}
	var err error
	for _, frame := range frames {
		var n int
		n, err = j.file.Write(frame)
		if err == nil && n != len(frame) {
			err = io.ErrShortWrite
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		err = j.file.Sync()
	}
	if err != nil {
		j.faulted = err
	}
	return err
}

func FrameSize(record Record) (int64, error) {
	frame, err := encodeFrame(record)
	return int64(len(frame)), err
}

// Compact atomically replaces the journal with a complete state snapshot.
// The separate lock file keeps the single-writer lock across the rename.
func (j *Journal) Compact(records []Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted != nil {
		return j.faulted
	}
	if j.file == nil {
		return errors.New("journal is closed")
	}
	dir := filepath.Dir(j.path)
	tmpPath := filepath.Join(dir, compactName)
	next, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := func(err error) error {
		_ = next.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	for _, record := range records {
		frame, err := encodeFrame(record)
		if err != nil {
			return cleanup(err)
		}
		if n, err := next.Write(frame); err != nil {
			return cleanup(err)
		} else if n != len(frame) {
			return cleanup(io.ErrShortWrite)
		}
	}
	if err := next.Sync(); err != nil {
		return cleanup(err)
	}
	if err := os.Rename(tmpPath, j.path); err != nil {
		return cleanup(err)
	}
	old := j.file
	j.file = next
	_ = old.Close()
	if err := syncDirectory(dir); err != nil {
		j.faulted = err
		return err
	}
	return nil
}

func encodeFrame(record Record) ([]byte, error) {
	if record.Version != journalVersion || record.Kind == "" {
		return nil, errors.New("invalid journal record")
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 || len(payload) > maxFrame {
		return nil, fmt.Errorf("journal frame exceeds %d bytes", maxFrame)
	}
	frame := make([]byte, 12+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(frame[4:8], crc32.Checksum(frame[:4], checksum))
	copy(frame[8:], payload)
	binary.BigEndian.PutUint32(frame[8+len(payload):], crc32.Checksum(payload, checksum))
	return frame, nil
}

func (j *Journal) Size() (int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return 0, errors.New("journal is closed")
	}
	info, err := j.file.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	lockErr := j.lock.Close()
	j.lock = nil
	return errors.Join(err, lockErr)
}

func (j *Journal) Err() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted == nil && j.file == nil {
		return errors.New("journal is closed")
	}
	return j.faulted
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func openPrivateFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%s must be a private regular file owned by the daemon user", path)
	}
	return f, nil
}
