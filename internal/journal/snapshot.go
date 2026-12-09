package journal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
)

type diskSnapshot struct {
	*os.File
	size    int64
	storage entryStorage
}

// snapshot opens the retained files before rotation can replace them and
// records their lengths so concurrent appends do not enter the export.
func (j *Journal) snapshot() ([]Entry, []diskSnapshot, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	ring := slices.Clone(j.ring)
	if j.opt.File == "" {
		return ring, nil, nil
	}
	var files []diskSnapshot
	for i, path := range []string{j.opt.File + ".1", j.opt.File} {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			var st os.FileInfo
			st, err = f.Stat()
			if err == nil {
				file := diskSnapshot{File: f, size: st.Size(), storage: savedActive}
				if i == 0 {
					file.storage = savedBackup
				}
				files = append(files, file)
				continue
			}
			f.Close()
		}
		closeSnapshots(files)
		return nil, nil, err
	}
	return ring, files, nil
}

func closeSnapshots(files []diskSnapshot) {
	for _, f := range files {
		f.Close()
	}
}

// Visit reads retained history without holding the journal lock during
// callbacks. Records are emitted in ID order unless a recovered backup
// overlaps with the active file. A memory copy of a disk record supplies its
// newer count; unrelated live and disk records with the same ID are both emitted.
func (j *Journal) Visit(emit func(Entry) error) error {
	ring, files, err := j.snapshot()
	if err != nil {
		return err
	}
	defer closeSnapshots(files)

	corrupt := 0
	for _, f := range files {
		bad, err := visitEntries(io.NewSectionReader(f.File, 0, f.size), func(e Entry) error {
			return mergeJournalEntry(&ring, e, f.storage, emit)
		})
		if err != nil {
			return err
		}
		corrupt += bad
	}
	if files != nil {
		j.corrupt.Store(int64(corrupt))
	}
	for _, e := range ring {
		if err := emit(e); err != nil {
			return err
		}
	}
	return nil
}

// mergeJournalEntry emits pending memory records up to the next disk ID.
func mergeJournalEntry(pending *[]Entry, disk Entry, storage entryStorage, emit func(Entry) error) error {
	ring := *pending
	for i, memory := range ring {
		// While visiting the backup, keep saved active-file records pending.
		// The active file may have reused IDs from a previously unreadable backup.
		if memory.ID > disk.ID || (storage == savedBackup && memory.storage == savedActive) {
			break
		}
		*pending = ring[i+1:]
		if memory.ID == disk.ID {
			if memory.storage == storage {
				return emit(memory)
			}
			if err := emit(disk); err != nil {
				return err
			}
			return emit(memory)
		}
		if err := emit(memory); err != nil {
			return err
		}
	}
	return emit(disk)
}

// visitEntries ignores malformed or oversized records and keeps reading later
// entries, returning how many non-blank lines it skipped. A filesystem error
// still stops the export.
func visitEntries(input io.Reader, emit func(Entry) error) (int, error) {
	reader := bufio.NewReaderSize(input, 64<<10)
	corrupt := 0
	for {
		raw, oversized, err := readJournalLine(reader)
		if err != nil && err != io.EOF {
			return corrupt, err
		}
		var e Entry
		if len(raw) > 0 && json.Unmarshal(raw, &e) == nil {
			if err := emit(e); err != nil {
				return corrupt, err
			}
		} else if oversized || len(bytes.TrimSpace(raw)) > 0 {
			corrupt++
		}
		if err == io.EOF {
			return corrupt, nil
		}
	}
}

// readJournalLine drains oversized lines while bounding memory use. Typical
// records fit the reader buffer and do not need a separate allocation.
// An oversized line returns no bytes and oversized set.
func readJournalLine(reader *bufio.Reader) (raw []byte, oversized bool, err error) {
	const maxRecord = 1 << 20
	part, err := reader.ReadSlice('\n')
	if err != bufio.ErrBufferFull {
		return part, false, err
	}
	raw = slices.Clone(part)
	for err == bufio.ErrBufferFull {
		part, err = reader.ReadSlice('\n')
		if len(raw)+len(part) > maxRecord {
			raw, oversized = nil, true
		}
		if !oversized {
			raw = append(raw, part...)
		}
	}
	return raw, oversized, err
}
