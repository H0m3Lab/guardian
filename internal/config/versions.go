// versions.go: saved versions of the settings, the first settings of a fresh install, and safe file writing.
// Used by the daemon and the settings page (cmd/guardian). Writes config.json and its versions on the flash, and
// optional files on the array. Untrusted: version ids from the page, and shared folders on the array that other users
// can write to.

package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// --- Versions: one copy per change ---

// Versions keeps copies of config.json on the flash: one per change (only when the content changes), the newest N
// kept, optionally copied to a folder on the array. This is app state, backed up; telemetry never goes here.
type Versions struct {
	Dir string // e.g. /boot/config/plugins/guardian/versions
}

// Version is one saved copy; the hash tells whether two copies have the same content.
type Version struct {
	ID     string    `json:"id"` // file name without .json
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
	Hash   string    `json:"hash"`
	Size   int64     `json:"size"`
}

// ErrCopyFailed: the version and config.json were saved; only the optional extra copy failed.
var ErrCopyFailed = errors.New("backup copy failed")

var (
	versionRe = regexp.MustCompile(`^config-(\d{8}-\d{6})-([a-z0-9-]{1,32})$`)
	reasonRe  = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Save stores b as a new version unless the newest version has the same content. Returns the version id ("" if
// unchanged). copyTo (optional) gets the same file.
// Proven (no write without a change, only the newest kept): config_test.go TestVersionsKeepNOnlyOnChangeAndFallback.
func (v Versions) Save(b []byte, reason string, now time.Time, keep int, copyTo string) (string, error) {
	if !reasonRe.MatchString(reason) {
		return "", errors.New("invalid version reason")
	}
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return "", err
	}
	list, _ := v.List()
	if len(list) > 0 && list[0].Hash == hashOf(b) {
		return "", nil // same content: no flash write
	}
	id := "config-" + now.UTC().Format("20060102-150405") + "-" + reason
	for i := 2; fileExists(filepath.Join(v.Dir, id+".json")); i++ {
		id = fmt.Sprintf("config-%s-%s%d", now.UTC().Format("20060102-150405"), reason, i)
	}
	if err := writeAtomic(filepath.Join(v.Dir, id+".json"), b, 0o600); err != nil {
		return "", err
	}
	if copyTo != "" {
		if err := copyOut(copyTo, id+".json", b); err != nil {
			v.prune(keep)
			return id, fmt.Errorf("%w: saved on flash, but the copy to %s failed: %v", ErrCopyFailed, copyTo, err)
		}
	}
	v.prune(keep)
	return id, nil
}

// List returns versions newest first.
func (v Versions) List() ([]Version, error) {
	ents, err := os.ReadDir(v.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Version
	for _, e := range ents {
		id := strings.TrimSuffix(e.Name(), ".json")
		m := versionRe.FindStringSubmatch(id)
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		at, err := time.Parse("20060102-150405", m[1])
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(v.Dir, e.Name()))
		if err != nil {
			continue
		}
		out = append(out, Version{ID: id, At: at, Reason: strings.TrimRight(m[2], "0123456789"), Hash: hashOf(b), Size: int64(len(b))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// Read returns one version's content (id validated, no path tricks).
// Proven: config_test.go TestVersionsKeepNOnlyOnChangeAndFallback.
func (v Versions) Read(id string) ([]byte, error) {
	if !versionRe.MatchString(id) {
		return nil, errors.New("invalid version id")
	}
	return os.ReadFile(filepath.Join(v.Dir, id+".json"))
}

// prune deletes the oldest versions beyond keep.
func (v Versions) prune(keep int) {
	list, err := v.List()
	if err != nil || keep <= 0 {
		return
	}
	for _, old := range list[min(keep, len(list)):] {
		os.Remove(filepath.Join(v.Dir, old.ID+".json"))
	}
}

// --- Loading and saving config.json ---

// LoadWithFallback loads path; if it is missing a valid config (corrupt or empty after a power cut on the FAT flash),
// it falls back to the newest valid saved version and reports which one.
// Proven: config_test.go TestVersionsKeepNOnlyOnChangeAndFallback.
func LoadWithFallback(path string, v Versions) (*Config, string, error) {
	c, err := Load(path)
	if err == nil {
		return c, "", nil
	}
	list, _ := v.List()
	for _, ver := range list {
		b, rerr := v.Read(ver.ID)
		if rerr != nil {
			continue
		}
		if vc, perr := Parse(b); perr == nil {
			return vc, ver.ID, nil
		}
	}
	return nil, "", err
}

// FirstRun writes the starting settings of a fresh install (this server's name and its own disks; nothing else is
// polled), so the Settings page works at once. Only when there is neither a settings file nor a saved version: an existing
// or damaged file is never replaced. Proven: config_test.go TestFirstRun.
func FirstRun(path string, v Versions, now time.Time) (bool, error) {
	if list, _ := v.List(); fileExists(path) || len(list) > 0 {
		return false, nil
	}
	c := &Config{Schema: CurrentSchema, ThisServer: hostname()}
	if !idRe.MatchString(c.ThisServer) {
		c.ThisServer = "server"
	}
	c.Targets = []Target{{ID: c.ThisServer + "-host", Server: c.ThisServer, Type: "host"}}
	if !idRe.MatchString(c.Targets[0].ID) { // a very long host name
		c.Targets[0].ID = "host"
	}
	c.applyDefaults()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	_, err := WriteConfig(path, c, v, "initial", now)
	return err == nil, err
}

// WriteConfig saves a validated config atomically to path, after storing a version of it.
// Invalid settings change nothing. When config.json itself cannot be written, the old settings stay but the new
// version remains in the list. Proven: config_test.go TestWriteConfigVersionsFirstAndRefusesInvalid,
// TestFailedConfigWriteIsAnErrorNotACopyWarning (the error).
func WriteConfig(path string, c *Config, v Versions, reason string, now time.Time) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	b, err := c.Marshal()
	if err != nil {
		return "", err
	}
	id, verr := v.Save(b, reason, now, c.Backup.KeepVersions, c.Backup.CopyTo)
	if verr != nil && !errors.Is(verr, ErrCopyFailed) {
		return "", fmt.Errorf("version not saved, config unchanged: %w", verr)
	}
	if err := writeAtomic(path, b, 0o600); err != nil {
		return "", fmt.Errorf("config.json not written (settings unchanged): %w", err)
	}
	return id, verr // only ErrCopyFailed (the optional extra copy) can reach here
}

// --- Writing files ---

// fileExists is also true for a link that leads nowhere.
func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

// writeAtomic writes a temp file in the same directory, syncs it and renames it into place.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := io.Copy(f, bytes.NewReader(b)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// copyOut writes name into dir, refusing symlinked folders or files.
func copyOut(dir, name string, b []byte) error {
	if err := ValidOutputPath(dir, true); err != nil {
		return err
	}
	if err := NoSymlinks(dir); err != nil {
		return err
	}
	return writeInside(filepath.Join(dir, name), b, 0o600, true)
}

// NoSymlinks refuses a path if it or any existing parent is a symbolic link.
// Parts that do not exist yet are fine. Proven (through WriteFileNoFollow): config_test.go
// TestOutputPathsRefuseSymlinks.
func NoSymlinks(p string) error {
	for cur := p; cur != "/" && cur != "."; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link", cur)
		}
	}
	return nil
}

// WriteFileNoFollow writes b to path atomically, refusing symlinks on the way (used for the Stackbrief summary).
func WriteFileNoFollow(path string, b []byte, mode os.FileMode) error {
	if err := NoSymlinks(path); err != nil {
		return err
	}
	return writeInside(path, b, mode, false)
}

// insideRoot opens the share or pool folder (/mnt/<name>) a path lies in. Everything done through it is held inside that
// folder by the kernel, so somebody who swaps a folder for a link after the NoSymlinks check cannot lead root's write or
// delete to another place. Proven: config_test.go TestWriteStaysInsideShare.
func insideRoot(path string) (*os.Root, string, error) {
	base := filepath.Dir(path)
	if parts := strings.SplitN(path, "/", 4); len(parts) == 4 && parts[1] == "mnt" {
		base = "/mnt/" + parts[2]
	}
	r, err := os.OpenRoot(base)
	if err != nil {
		return nil, "", err
	}
	rel, err := filepath.Rel(base, path)
	if err != nil {
		r.Close()
		return nil, "", err
	}
	return r, rel, nil
}

// writeInside writes a new temp file with a random name and renames it into place, all inside the share. mkdir also
// makes missing folders. Proven: config_test.go TestWriteStaysInsideShare.
func writeInside(path string, b []byte, mode os.FileMode, mkdir bool) error {
	r, rel, err := insideRoot(path)
	if err != nil {
		return err
	}
	defer r.Close()
	if d := filepath.Dir(rel); mkdir && d != "." {
		if err := r.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(rel), "."+filepath.Base(rel)+".tmp"+hex.EncodeToString(rnd[:]))
	f, err := r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if werr == nil {
		werr = f.Chmod(mode)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = r.Rename(tmp, rel)
	}
	if werr != nil {
		_ = r.Remove(tmp)
	}
	return werr
}

// RemoveInside deletes one file, held inside its share like writeInside.
// Proven: config_test.go TestWriteStaysInsideShare.
func RemoveInside(path string) error {
	r, rel, err := insideRoot(path)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.Remove(rel)
}
