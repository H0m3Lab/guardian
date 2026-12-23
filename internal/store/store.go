// Package store keeps Guardian's small local state: the latest snapshot (atomic JSON) and a bounded
// power history (JSON lines per server). Nothing here ever holds a credential.
package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// PowerKeep is how much power history is kept.
const PowerKeep = 7 * 24 * time.Hour

// nameRe: server and file names become paths here; no "/" means no way out of the data dir. (untested)
var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// --- The store and its folder ---

// Store is one data dir. mu makes the writes of one process wait for each other; it does not protect against another
// process (schedrun.go takes its own file lock for jobs.jsonl).
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open makes the sub-folders (root only). The caller checks first that dir itself is there and usable.
func Open(dir string) (*Store, error) {
	for _, sub := range []string{"power", "peers"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir}, nil
}

func (s *Store) Dir() string { return s.dir }

// --- JSON files: replaced whole ---

// WriteJSON writes name atomically (tmp + fsync + rename).
// name comes from the program or is a server name the settings accepted; it is not checked again here.
func (s *Store) WriteJSON(name string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeAtomic(filepath.Join(s.dir, name), v)
}

// writeAtomic: a power cut leaves the old file or the new one, never half of one. (untested)
func writeAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return replaceFile(path, b)
}

// replaceFile swaps in the new content only when all of it is on the disk; on any error the old file stays. Proven:
// store_test.go TestFullDiskKeepsTheHistory.
func replaceFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// ReadJSON reads a file written by WriteJSON. Missing and damaged both come back as an error; callers then start empty.
func (s *Store) ReadJSON(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// --- Power history: one JSON line per reading ---

// AppendPower adds one sample for server.
// A name that is not a plain file name is dropped without an error.
func (s *Store) AppendPower(server string, p model.PowerSample) error {
	if !nameRe.MatchString(server) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dir, "power", server+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, _ := json.Marshal(p)
	_, err = f.Write(append(b, '\n'))
	return err
}

// Power returns the samples for server newer than since.
// No history yet, or a name that is not a plain file name, gives an empty result.
func (s *Store) Power(server string, since time.Time) ([]model.PowerSample, error) {
	if !nameRe.MatchString(server) {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return readPower(filepath.Join(s.dir, "power", server+".jsonl"), since)
}

// readPower skips damaged lines, such as a last line cut off by a power loss.
func readPower(path string, since time.Time) ([]model.PowerSample, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []model.PowerSample
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var p model.PowerSample
		if json.Unmarshal(sc.Bytes(), &p) == nil && p.T.After(since) {
			out = append(out, p)
		}
	}
	return out, sc.Err()
}

// PrunePower rewrites every power file keeping only the last PowerKeep.
// A file that cannot be read, or not rewritten (a full disk), is left as it is and reported.
func (s *Store) PrunePower(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(s.dir, "power", "*.jsonl"))
	var errs []error
	for _, f := range files {
		keep, err := readPower(f, now.Add(-PowerKeep))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var out bytes.Buffer
		for _, p := range keep {
			b, _ := json.Marshal(p)
			out.Write(append(b, '\n'))
		}
		if err := replaceFile(f, out.Bytes()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// --- Small logs with a size limit (gate.jsonl, jobs.jsonl) ---

// AppendLine appends one JSON line to name (small logs such as the M2 gate record), capped at maxBytes: when the
// file is larger, its older half is dropped.
func (s *Store) AppendLine(name string, v any, maxBytes int64) error {
	if !nameRe.MatchString(name) {
		return os.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p := filepath.Join(s.dir, name)
	if fi, err := os.Stat(p); err == nil && fi.Size() > maxBytes {
		if old, err := os.ReadFile(p); err == nil {
			keep := old[len(old)/2:]
			// start at a whole line
			if i := indexByte(keep, '\n'); i >= 0 {
				keep = keep[i+1:]
			}
			_ = replaceFile(p, keep) // failed: the old file is still whole and only stays longer
		}
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// indexByte is the position of the first c in b, -1 when there is none.
func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}
