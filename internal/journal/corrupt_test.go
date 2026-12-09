package journal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Damaged lines in retained files are counted at startup and recounted by an
// export, because storage can corrupt records after they were written.
func TestCorruptRecordsAreCountedAtLoadAndExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system.jsonl")
	j := New(Options{File: path})
	for range 4 {
		j.Add(Entry{Level: "INFO", Source: "keenproxy", Message: "ok"})
	}
	j.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	lines[1][0] = '+' // a one-bit flip of the opening brace
	lines[2] = append([]byte{0, 0, 0}, lines[2][3:]...)
	if err := os.WriteFile(path, append(bytes.Join(lines, nil), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	j = New(Options{File: path})
	if got := j.CorruptRecords(); got != 2 {
		t.Fatalf("corrupt records after load = %d, want 2", got)
	}
	var ids []uint64
	if err := j.Visit(func(e Entry) error { ids = append(ids, e.ID); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != 1 || ids[1] != 4 {
		t.Fatalf("readable IDs = %v, want [1 4]", ids)
	}

	// Damage found later, such as data lost after a page-cache eviction,
	// appears at the next export.
	raw, _ = os.ReadFile(path)
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(`{"id":1,`), []byte(`{"id":1;`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := j.Visit(func(Entry) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := j.CorruptRecords(); got != 3 {
		t.Fatalf("corrupt records after export = %d, want 3", got)
	}
}
