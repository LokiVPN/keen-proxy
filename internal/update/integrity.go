package update

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Integrity compares installed files with the SHA256 hashes the installer
// wrote to the release record after verifying the download. A file whose
// bytes changed later points to failing storage or memory.
type Integrity struct {
	// Checked is false for installations whose record has no hashes, such as
	// releases installed before v0.16.1 or an unmanaged binary.
	Checked bool `json:"checked"`
	// Mismatched lists record paths, relative to the installation prefix,
	// that are missing or differ from their recorded hash.
	Mismatched []string `json:"mismatched,omitempty"`
}

// integrityInterval bounds how often the installed binary is hashed; the
// panel refreshes status often and the binary has tens of megabytes.
const integrityInterval = 15 * time.Minute

type integrityCache struct {
	mu      sync.Mutex
	checked time.Time
	result  Integrity
}

// Integrity checks the installed files at most once per integrityInterval.
func (m *Manager) Integrity() Integrity {
	if m == nil {
		return Integrity{}
	}
	c := &m.integrity
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checked.IsZero() || time.Since(c.checked) >= integrityInterval {
		c.result, c.checked = checkIntegrity(m.metadata, m.prefix), time.Now()
	}
	return c.result
}

// checkIntegrity reads "sha256:<relative path> <hex>" lines from the record.
// Lines that are not well-formed are ignored, so a damaged record is reported
// only through the files it still names.
func checkIntegrity(record, prefix string) Integrity {
	f, err := os.Open(record)
	if err != nil {
		return Integrity{}
	}
	defer f.Close()
	var result Integrity
	scan := bufio.NewScanner(io.LimitReader(f, 4096))
	for scan.Scan() {
		key, want, ok := strings.Cut(scan.Text(), " ")
		path, hashed := strings.CutPrefix(key, "sha256:")
		if !ok || !hashed || !filepath.IsLocal(path) || len(want) != sha256.Size*2 {
			continue
		}
		result.Checked = true
		if fileSHA256(filepath.Join(prefix, path)) != strings.ToLower(want) {
			result.Mismatched = append(result.Mismatched, path)
		}
	}
	return result
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
