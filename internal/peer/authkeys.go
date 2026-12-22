package peer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// root's authorized_keys also carries the DR standby key that replication depends on. Every edit here:
//   - touches only lines carrying the Guardian marker for that peer,
//   - refuses when the flash and live copies already differ outside Guardian's lines,
//   - keeps a timestamped copy, writes a temp file in the same folder and renames it into place,
//   - re-reads and verifies every other line is byte-identical, else restores the copy and fails.

var ErrDrift = errors.New("the flash and live authorized_keys differ outside Guardian's lines; fix that first (nothing changed)")

// managedRe is exactly the line pairing writes. Someone else's key that only has a similar comment is not ours and is
// never touched. Proven: peer_test.go TestLookalikeLineIsNotOurs.
var managedRe = regexp.MustCompile(`^restrict,from="[0-9a-fA-F:.,]+",command="[^" ]+ peer-api ([A-Za-z0-9][A-Za-z0-9._-]{0,63})" ssh-ed25519 [A-Za-z0-9+/=]+ ` +
	regexp.QuoteMeta(ManagedMark) + `([A-Za-z0-9][A-Za-z0-9._-]{0,63})\r?$`)

func isManaged(line string) bool {
	m := managedRe.FindStringSubmatch(line)
	return m != nil && m[1] == m[2]
}

func isManagedFor(line, name string) bool {
	return isManaged(line) && strings.HasSuffix(strings.TrimRight(line, "\r"), " "+ManagedMark+name)
}

// OtherLinesHash hashes every line Guardian does not manage (byte-exact, order kept).
func OtherLinesHash(content []byte) string {
	h := sha256.New()
	for _, l := range strings.Split(string(content), "\n") {
		if isManaged(l) || l == "" {
			continue
		}
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ManagedPeers lists the peer names that have a managed line.
func ManagedPeers(content []byte) []string {
	var out []string
	for _, l := range strings.Split(string(content), "\n") {
		if !isManaged(l) {
			continue
		}
		if i := strings.LastIndex(l, ManagedMark); i >= 0 {
			out = append(out, strings.TrimSpace(l[i+len(ManagedMark):]))
		}
	}
	sort.Strings(out)
	return out
}

// edit returns content with name's managed line replaced by line ("" removes it). Other lines are kept as bytes.
func edit(content []byte, name, line string) []byte {
	s := string(content)
	trailing := strings.HasSuffix(s, "\n") || s == ""
	parts := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if s == "" {
		parts = nil
	}
	var out []string
	for _, l := range parts {
		if isManagedFor(l, name) {
			continue
		}
		out = append(out, l)
	}
	if line != "" {
		out = append(out, line)
	}
	r := strings.Join(out, "\n")
	if trailing || line != "" {
		r += "\n"
	}
	if len(out) == 0 {
		r = ""
	}
	return []byte(r)
}

// SetAuthorized adds/replaces (line != "") or removes (line == "") the managed line for name in every file.
func SetAuthorized(files []string, name, line string, now time.Time) error {
	if !nameRe.MatchString(name) {
		return errors.New("invalid peer name")
	}
	if line != "" && (strings.ContainsAny(line, "\r\n") || !isManagedFor(line, name)) {
		return errors.New("refusing to write a line that is not an Guardian peer line")
	}
	type state struct {
		path, backup string
		orig         []byte
		mode         os.FileMode
	}
	var st []state
	var want string
	for i, f := range files {
		fi, err := os.Lstat(f)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file; refusing to edit it", f)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		h := OtherLinesHash(b)
		if i == 0 {
			want = h
		} else if h != want {
			return ErrDrift
		}
		st = append(st, state{path: f, orig: b, mode: fi.Mode().Perm()})
	}
	restore := func(upto int) {
		for j := 0; j <= upto && j < len(st); j++ {
			_ = atomicWrite(st[j].path, st[j].orig, st[j].mode)
		}
	}
	for i := range st {
		// never overwrite an existing copy (two edits in the same second must not lose the older one)
		bk := fmt.Sprintf("%s.ug-bak-%s", st[i].path, now.UTC().Format("20060102-150405"))
		for n := 2; fileExists(bk); n++ {
			bk = fmt.Sprintf("%s.ug-bak-%s-%02d", st[i].path, now.UTC().Format("20060102-150405"), n)
		}
		if err := atomicWrite(bk, st[i].orig, 0o600); err != nil {
			restore(i - 1)
			return fmt.Errorf("backup copy of %s: %w", st[i].path, err)
		}
		st[i].backup = bk
		pruneBackups(st[i].path, 3)
		nb := edit(st[i].orig, name, line)
		if err := atomicWrite(st[i].path, nb, st[i].mode); err != nil {
			restore(i)
			return fmt.Errorf("write %s: %w", st[i].path, err)
		}
		got, err := os.ReadFile(st[i].path)
		ok := err == nil && OtherLinesHash(got) == want
		found := ""
		for _, l := range strings.Split(string(got), "\n") {
			if isManagedFor(l, name) {
				found = l
			}
		}
		if found != line {
			ok = false
		}
		if !ok {
			restore(i)
			return fmt.Errorf("verification of %s failed; restored the previous copy", st[i].path)
		}
	}
	return nil
}

func pruneBackups(path string, keep int) {
	m, _ := filepath.Glob(path + ".ug-bak-*")
	sort.Strings(m)
	for len(m) > keep {
		os.Remove(m[0])
		m = m[1:]
	}
}

func atomicWrite(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	os.Chmod(tmp, mode)
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }
