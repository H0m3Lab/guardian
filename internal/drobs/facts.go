// facts.go: collects this server's own DR facts.
// Called by the daemon every few minutes (collectDR in cmd/guardian/daemon.go). Reads the role, peer and schedule
// files, Unraid settings, the DR scripts, their state files and log; runs a few read-only zfs, zpool and docker
// commands. Writes nothing.
// Untrusted: the content of those files and the command output. The facts go into the report peers read, so no secret
// may get in.

package drobs

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- Commands: read-only allowlist ---

// Runner executes the few read-only commands the observer uses. The real one enforces the allowlist.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ErrNotAllowed is returned for any command outside the read-only allowlist.
var ErrNotAllowed = errors.New("command not allowed: the observer only lists and reads")

// Allowed is the read-only allowlist: zfs list/get, zpool list, docker ps. Everything else is refused.
// Stops the observer from ever changing a pool or a container. Proven: drobs_test.go
// TestCollectIsReadOnlyAndSkipsPoolWhenNotAllowed.
func Allowed(name string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch name {
	case "zfs":
		return args[0] == "list" || args[0] == "get"
	case "zpool":
		return args[0] == "list"
	case "docker":
		return args[0] == "ps"
	}
	return false
}

// ExecRunner runs allowlisted commands with a hard timeout, from "/", with a fixed PATH.
type ExecRunner struct{ Timeout time.Duration }

// Run checks the allowlist before anything starts.
func (r ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !Allowed(name, args) {
		return nil, ErrNotAllowed
	}
	to := r.Timeout
	if to == 0 {
		to = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = "/" // never hold a working directory on the pool (array stop)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s %s timed out", name, args[0])
	}
	return out, err
}

// --- What is collected ---

// Settings for one collection (from the local DR config plus the daemon's state).
type Settings struct {
	Root        string // filesystem prefix ("" in production; a temp dir in tests)
	ScriptsDir  string
	DRDir       string // role, peer, dr.conf, boot-guard.sh
	CronFile    string
	PoolAllowed bool // false while the daemon runs in RAM mode (array stopping/stopped): no /mnt access at all
	ManagedMark string
}

// Snap is one replication snapshot. The GUID stays the same on both servers; the name alone proves nothing.
type Snap struct {
	Name      string    `json:"name"`
	GUID      string    `json:"guid"`
	CreateTxg uint64    `json:"createtxg"`
	Creation  time.Time `json:"creation"`
}

// Dataset is one replicated dataset on this server.
type Dataset struct {
	Name     string `json:"name"`
	Set      string `json:"set"` // frequent | nightly
	ReadOnly string `json:"readonly,omitempty"`
	Snaps    []Snap `json:"snaps"` // repl-* snapshots, oldest first (last 12)
	Error    string `json:"error,omitempty"`
}

// StateEntry is the last snapshot replicate.sh sent for a dataset, and when.
type StateEntry struct {
	Snap string    `json:"snap"`
	At   time.Time `json:"at"`
}

// Job is one line of the DR schedule with its previous and next run.
type Job struct {
	Spec    string    `json:"spec"`
	Script  string    `json:"script"`
	Args    string    `json:"args,omitempty"`
	Prev    time.Time `json:"prev_scheduled,omitempty"`
	Next    time.Time `json:"next_scheduled,omitempty"`
	Error   string    `json:"error,omitempty"`
	Managed string    `json:"managed,omitempty"` // Phase B job name
}

// --- Collecting ---

// Facts is everything one server observes about its own DR state. All times are this server's clock.
type Facts struct {
	ObservedAt      time.Time             `json:"observed_at"`
	Role            string                `json:"role"` // primary | standby | fenced | "" (no role file)
	PeerAddress     string                `json:"peer_address,omitempty"`
	PoolMounted     bool                  `json:"pool_mounted"`
	Lib             map[string]string     `json:"lib"`
	LibUnparsed     []string              `json:"lib_unparsed,omitempty"`
	LibMD5          string                `json:"lib_md5,omitempty"`
	Scripts         map[string]string     `json:"scripts"` // file -> md5
	BootGuardMD5    string                `json:"boot_guard_md5,omitempty"`
	GoRunsBootGuard bool                  `json:"go_runs_boot_guard"`
	CronPresent     bool                  `json:"cron_present"`
	CronMD5         string                `json:"cron_md5,omitempty"`
	Jobs            []Job                 `json:"jobs"`
	PoolHealth      string                `json:"pool_health,omitempty"`
	PoolCapacity    string                `json:"pool_capacity,omitempty"`
	Datasets        []Dataset             `json:"datasets"`
	ResumeTokens    []string              `json:"resume_tokens"`
	State           map[string]StateEntry `json:"state"`   // per dataset (primary)
	Failing         map[string]string     `json:"failing"` // set -> reason (primary)
	SyncOK          time.Time             `json:"sync_ok,omitempty"`
	LastCheck       *CheckResult          `json:"last_check,omitempty"`
	UnraidVersion   string                `json:"unraid_version,omitempty"`
	Plugins         []string              `json:"plugins"`
	LicenseReal     bool                  `json:"license_real"`
	GUIPort         string                `json:"gui_port,omitempty"`
	DockerEnabled   string                `json:"docker_enabled,omitempty"`
	VMService       string                `json:"vm_service,omitempty"`
	Containers      []string              `json:"containers"`
	ImagesTotal     int                   `json:"images_total"`
	ImagesMissing   []string              `json:"images_missing"`
	StandbyKey      string                `json:"standby_key,omitempty"`     // fingerprint of this server's DR SSH key
	AuthorizedKeys  []string              `json:"authorized_keys,omitempty"` // fingerprints of non-Guardian keys root accepts
	Errors          []string              `json:"errors,omitempty"`
	// the pair member's own setting: containers its admin allows on the standby (decides the "services" check)
	AllowStandbyContainers []string `json:"allow_standby_containers,omitempty"`
}

// Collect gathers Facts. It never writes and never executes anything outside the allowlist.
// A part that cannot be read stays empty; some of these failures are also listed in Errors. Proven (changes no file,
// allowed commands only): drobs_test.go TestCollectIsReadOnlyAndSkipsPoolWhenNotAllowed.
func Collect(ctx context.Context, s Settings, r Runner, now time.Time) *Facts {
	f := &Facts{ObservedAt: now, Lib: map[string]string{}, Scripts: map[string]string{}, State: map[string]StateEntry{},
		Failing: map[string]string{}, Jobs: []Job{}, Datasets: []Dataset{}, ResumeTokens: []string{}, Plugins: []string{},
		Containers: []string{}, ImagesMissing: []string{}}
	p := func(path string) string { return filepath.Join(s.Root, path) }
	errf := func(format string, a ...any) { f.Errors = append(f.Errors, fmt.Sprintf(format, a...)) }
	hl := s.DRDir

	// --- Flash: role, schedule, plugins, license, services, SSH keys ---
	f.Role = strings.TrimSpace(readSmall(p(hl + "/role")))
	f.PeerAddress = strings.TrimSpace(readSmall(p(hl + "/peer")))
	f.BootGuardMD5 = md5File(p(hl + "/boot-guard.sh"))
	f.GoRunsBootGuard = strings.Contains(readSmall(p("/boot/config/go")), "boot-guard.sh")
	if s.CronFile != "" {
		if b, err := os.ReadFile(p(s.CronFile)); err == nil {
			f.CronPresent, f.CronMD5 = true, md5Hex(b)
			for _, j := range ParseCron(string(b)) {
				f.Jobs = append(f.Jobs, Job{Spec: j.Spec, Script: j.Script, Args: j.Args, Prev: j.Prev(now), Next: j.Next(now), Error: j.Error, Managed: j.Managed})
			}
		}
	}
	f.UnraidVersion = cfgValue(readSmall(p("/etc/unraid-version")), "version")
	if m, _ := filepath.Glob(p("/boot/config/plugins/*.plg")); m != nil {
		for _, x := range m {
			f.Plugins = append(f.Plugins, filepath.Base(x))
		}
		sort.Strings(f.Plugins)
	}
	if keys, _ := filepath.Glob(p("/boot/config/*.key")); keys != nil {
		for _, k := range keys {
			if !strings.EqualFold(filepath.Base(k), "Trial.key") {
				f.LicenseReal = true
			}
		}
	}
	f.GUIPort = cfgValue(readSmall(p("/boot/config/ident.cfg")), "PORT")
	f.DockerEnabled = cfgValue(readSmall(p("/boot/config/docker.cfg")), "DOCKER_ENABLED")
	f.VMService = cfgValue(readSmall(p("/boot/config/domain.cfg")), "SERVICE")
	f.StandbyKey = keyFingerprint(readSmall(p("/root/.ssh/id_ed25519_standby.pub")))
	f.AuthorizedKeys = authorizedFingerprints(readSmall(p("/boot/config/ssh/root/authorized_keys")), s.ManagedMark)

	// --- Pool: only while the array is started ---
	// Reading the pool while the array stops could keep it from unmounting. Proven (not allowed = no command, no pool
	// read): drobs_test.go TestCollectIsReadOnlyAndSkipsPoolWhenNotAllowed.
	mdStarted := strings.Contains(readSmall(p("/var/local/emhttp/var.ini")), `mdState="STARTED"`)
	if !s.PoolAllowed || !mdStarted {
		return f // array not started (or stopping): no pool reads at all
	}
	if s.ScriptsDir == "" {
		errf("DR scripts folder not configured")
		return f
	}
	lib, err := os.ReadFile(p(s.ScriptsDir + "/standby-lib.sh"))
	if err != nil {
		errf("standby-lib.sh not readable")
		return f
	}
	f.LibMD5 = md5Hex(lib)
	// settings: dr.conf next to role/peer (generic scripts) or the assignments in standby-lib.sh (older script sets)
	var src string
	f.Lib, f.LibUnparsed, src, _ = ReadLib(s.Root, s.ScriptsDir, hl)
	if m, _ := filepath.Glob(p(s.ScriptsDir + "/*.sh")); m != nil {
		for _, x := range m {
			f.Scripts[filepath.Base(x)] = md5File(x)
		}
	}
	// The name goes into commands and paths, so anything but a plain name stops here (untested).
	pool := f.Lib["POOL"]
	if pool == "" || !zfsNameRe.MatchString(pool) {
		errf("POOL not parsed from %s", src)
		return f
	}
	if out, err := r.Run(ctx, "zpool", "list", "-H", "-o", "health,capacity", pool); err == nil {
		fs := strings.Fields(string(out))
		if len(fs) >= 2 {
			f.PoolMounted, f.PoolHealth, f.PoolCapacity = true, fs[0], fs[1]
		}
	} else {
		errf("zpool list %s: %v", pool, err)
		return f
	}
	// A resume token means a receive was cut off half-way.
	if out, err := r.Run(ctx, "zfs", "get", "-H", "-o", "name,value", "-r", "receive_resume_token", pool); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			fs := strings.Fields(l)
			if len(fs) == 2 && fs[1] != "-" {
				f.ResumeTokens = append(f.ResumeTokens, fs[0])
			}
		}
	} else {
		errf("%s: %v", unreadResume, err)
	}
	for _, set := range []struct{ name, v string }{{"frequent", "FREQ_DS"}, {"nightly", "NIGHT_DS"}} {
		for _, ds := range strings.Fields(f.Lib[set.v]) {
			if !zfsNameRe.MatchString(ds) {
				continue
			}
			f.Datasets = append(f.Datasets, dataset(ctx, r, pool, ds, set.name))
		}
	}
	// --- State files of replicate.sh and sync-config.sh ---
	if st := f.Lib["STATE"]; st != "" {
		for _, d := range f.Datasets {
			if txt := readSmall(p(st + "/" + d.Name)); txt != "" {
				fs := strings.Fields(txt)
				if len(fs) == 2 {
					if sec, err := strconv.ParseInt(fs[1], 10, 64); err == nil {
						f.State[d.Name] = StateEntry{Snap: fs[0], At: time.Unix(sec, 0).UTC()}
					}
				}
			}
		}
		if m, _ := filepath.Glob(p(st + "/failing-*")); m != nil {
			for _, x := range m {
				f.Failing[strings.TrimPrefix(filepath.Base(x), "failing-")] = strings.TrimSpace(readSmall(x))
			}
		}
		if sec, err := strconv.ParseInt(strings.TrimSpace(readSmall(p(st+"/sync-ok"))), 10, 64); err == nil {
			f.SyncOK = time.Unix(sec, 0).UTC()
		}
	}
	// --- Exported container images: listed in the manifest, present on this server? ---
	if out := f.Lib["OUT"]; out == "" {
		errf("%s: OUT not known", unreadImages)
	} else {
		if _, err := os.Stat(p(out + "/images/manifest.tsv")); err != nil {
			errf("%s: %v", unreadImages, err)
		}
		man := readSmall(p(out + "/images/manifest.tsv"))
		for _, l := range strings.Split(man, "\n") {
			fs := strings.Split(l, "\t")
			// Stops a manifest line from pointing outside the images folder (untested).
			if len(fs) < 3 || fs[2] == "" || strings.Contains(fs[2], "/") {
				continue
			}
			f.ImagesTotal++
			if fi, err := os.Stat(p(out + "/images/" + fs[2])); err != nil || fi.Size() == 0 {
				f.ImagesMissing = append(f.ImagesMissing, fs[2])
			}
		}
	}
	// --- Last standby-check.sh run; the standby logs to /var/log because its pool is read-only ---
	logPath := "/var/log/standby-check.log"
	if f.Role == "primary" && f.Lib["LOGDIR"] != "" {
		logPath = f.Lib["LOGDIR"] + "/standby-check.log"
	}
	if txt, err := ReadTail(p(logPath), 64<<10); err == nil {
		f.LastCheck = ParseCheckLog(txt, time.Local)
	}
	// --- Running containers ---
	if f.DockerEnabled == "yes" {
		if out, err := r.Run(ctx, "docker", "ps", "--format", "{{.Names}}"); err == nil {
			for _, n := range strings.Fields(string(out)) {
				f.Containers = append(f.Containers, n)
			}
			sort.Strings(f.Containers)
		} else {
			errf("%s: %v", unreadContainers, err)
		}
	}
	return f
}

// How a part that could not be read starts in Errors. ComparePair looks for these, so an empty list is never taken for
// "nothing there". Kept in Errors, not in a new field: a server with an older version refuses reports with unknown fields.
const (
	unreadResume     = "receive_resume_token"
	unreadContainers = "docker ps"
	unreadImages     = "image list"
)

// unread: could this part not be read when the facts were collected?
func (f *Facts) unread(part string) bool {
	for _, e := range f.Errors {
		if strings.HasPrefix(e, part+": ") {
			return true
		}
	}
	return false
}

// zfsNameRe: one pool or dataset name, no slash. It cannot start with "-", so a command never takes it for an option.
var zfsNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

// dataset reads the last 12 replication snapshots of one dataset and whether it is read-only.
func dataset(ctx context.Context, r Runner, pool, ds, set string) Dataset {
	d := Dataset{Name: ds, Set: set, Snaps: []Snap{}}
	full := pool + "/" + ds
	out, err := r.Run(ctx, "zfs", "list", "-H", "-p", "-t", "snapshot", "-o", "name,guid,createtxg,creation", "-s", "createtxg", "-d1", full)
	if err != nil {
		d.Error = "snapshots not listed"
		return d
	}
	for _, l := range strings.Split(string(out), "\n") {
		fs := strings.Fields(l)
		if len(fs) != 4 {
			continue
		}
		_, name, _ := strings.Cut(fs[0], "@")
		if !strings.HasPrefix(name, "repl-") {
			continue
		}
		txg, _ := strconv.ParseUint(fs[2], 10, 64)
		c, _ := strconv.ParseInt(fs[3], 10, 64)
		d.Snaps = append(d.Snaps, Snap{Name: name, GUID: fs[1], CreateTxg: txg, Creation: time.Unix(c, 0).UTC()})
	}
	if len(d.Snaps) > 12 {
		d.Snaps = d.Snaps[len(d.Snaps)-12:]
	}
	if out, err := r.Run(ctx, "zfs", "get", "-H", "-o", "value", "readonly", full); err == nil {
		d.ReadOnly = strings.TrimSpace(string(out))
	}
	return d
}

// readSmall returns up to 256 KiB of a file, or "" when it cannot be read.
func readSmall(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 256<<10)
	n, _ := f.Read(b)
	return string(b[:n])
}

func md5Hex(b []byte) string { s := md5.Sum(b); return hex.EncodeToString(s[:]) }

func md5File(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return md5Hex(b)
}

// cfgValue reads KEY="value" from Unraid-style cfg/ini text.
func cfgValue(text, key string) string {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if ok && k == key {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// keyFingerprint returns "SHA256:<base64>" (as ssh-keygen -l shows) for the first key in an OpenSSH public key line.
func keyFingerprint(line string) string {
	for _, f := range strings.Fields(line) {
		if b, err := base64.StdEncoding.DecodeString(f); err == nil && len(b) > 20 {
			s := sha256.Sum256(b)
			return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(s[:]), "=")
		}
	}
	return ""
}

// authorizedFingerprints lists the keys root accepts, without Guardian's own peer lines. Only fingerprints leave the
// server. Options such as from= are not looked at.
func authorizedFingerprints(text, managedMark string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || (managedMark != "" && strings.Contains(l, managedMark)) {
			continue
		}
		if fp := keyFingerprint(l); fp != "" {
			out = append(out, fp)
		}
	}
	sort.Strings(out)
	return out
}
