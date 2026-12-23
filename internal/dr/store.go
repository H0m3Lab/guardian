// store.go: the script checks before a DR action, the one-time previews, the action history and the evidence verdict.
// Called by the daemon, the DR runner and the scheduled jobs (cmd/guardian). Reads the DR scripts and dr.conf;
// appends to the history file on the flash. Untrusted: the nonce and the typed words from the page, and the scripts
// folder until it is checked.

package dr

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// --- Scripts: only files that root alone can change are run as root ---

// ScriptNames are hashed and compared between the pair members before any action.
var ScriptNames = []string{"promote.sh", "demote.sh", "standby-verify.sh", "standby-lib.sh", "replicate.sh", "sync-config.sh"}

// sourceRE finds a line that loads standby-lib.sh by a fixed path (older script sets).
var sourceRE = regexp.MustCompile(`(?m)^\s*\.\s+(\S+/standby-lib\.sh)\s*$`)

// selfSourceRE is the generic scripts' form: load standby-lib.sh from the script's own folder. Guardian runs the
// scripts as <scripts_dir>/<name>, so that folder is always the checked one. Proven: store_test.go TestCheckScripts*.
var selfSourceRE = regexp.MustCompile(`(?m)^\. "\$\(cd "\$\(dirname "\$0"\)" && pwd\)/standby-lib\.sh"\s*$`)

// CheckScripts makes sure dir really holds the scripts that will run: every script present, owned by root,
// not writable by group or others; and the action scripts source standby-lib.sh from this same dir: either their own
// folder (generic scripts) or a hard-coded path equal to dir (older script sets: a different scripts_dir would hash
// files that are not the ones executed). Returns the hashes.
// Proven: store_test.go TestCheckScripts, TestCheckScriptsSelfSource, TestCheckScriptUnsafe.
func CheckScripts(dir string) (map[string]string, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, errors.New("scripts folder not set")
	}
	hashes := map[string]string{}
	if err := rootOnly(dir, true); err != nil { // whoever can write the folder can swap a checked script
		return nil, fmt.Errorf("scripts folder: %v", err)
	}
	for _, n := range ScriptNames {
		p := filepath.Join(dir, n)
		if _, err := os.Lstat(p); err != nil {
			return nil, fmt.Errorf("%s missing", n)
		}
		if err := rootOnly(p, false); err != nil {
			return nil, fmt.Errorf("%s %v", n, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("%s not readable", n)
		}
		if n == "promote.sh" || n == "demote.sh" || n == "standby-verify.sh" {
			m := sourceRE.FindStringSubmatch(string(b))
			if !selfSourceRE.Match(b) && (m == nil || filepath.Dir(m[1]) != dir) {
				return nil, fmt.Errorf("%s loads standby-lib.sh from another folder than %s", n, dir)
			}
		}
		sum := sha256.Sum256(b)
		hashes[n] = hex.EncodeToString(sum[:])
	}
	return hashes, nil
}

// rootOnly: p is a real file (or folder), owned by root, that nobody else can write.
// Stops another user from getting a changed script run as root. The folders above p are not checked here: see LooseParent.
// Proven: store_test.go TestCheckScriptUnsafe.
func rootOnly(p string, dir bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return errors.New("is missing")
	}
	if dir && !fi.IsDir() {
		return errors.New("is not a real folder")
	}
	if !dir && !fi.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return errors.New("is writable by group or others")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return errors.New("is not owned by root")
	}
	return nil
}

// CheckScript is the check for one scheduled script: it, standby-lib.sh and their folder can be changed only by root.
// A script that is not there is reported as ErrNoScript (the cron line then tries it itself, as without Guardian).
// Proven: store_test.go TestCheckScriptUnsafe.
func CheckScript(dir, name string) error {
	if _, err := os.Lstat(filepath.Join(dir, name)); os.IsNotExist(err) {
		return ErrNoScript
	}
	if err := rootOnly(dir, true); err != nil {
		return fmt.Errorf("scripts folder: %v", err)
	}
	for _, n := range []string{name, "standby-lib.sh"} {
		if err := rootOnly(filepath.Join(dir, n), false); err != nil {
			return fmt.Errorf("%s %v", n, err)
		}
	}
	return nil
}

// LooseParent returns the first folder above dir in which somebody other than root could put another folder in dir's place
// ("" = none). Only told on the page, never a reason to refuse: on Unraid the top of a pool is normally writable for
// everyone, so refusing would stop replication and DR on nearly every server.
// Not loose: a folder only root can write; a sticky one (like /tmp) where the next folder belongs to root; and one where the
// next folder is a dataset of its own, because a mounted folder cannot be renamed or replaced. Proven: lines_test.go
// TestLooseParent, TestIsMounted.
func LooseParent(dir string) string {
	if !filepath.IsAbs(dir) {
		return ""
	}
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	for d := filepath.Clean(dir); d != "/"; d = filepath.Dir(d) {
		up := filepath.Dir(d)
		fi, err := os.Lstat(d)
		ui, uerr := os.Stat(up)
		if err != nil || uerr != nil {
			return ""
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		us, uok := ui.Sys().(*syscall.Stat_t)
		if !ok || !uok {
			return ""
		}
		rootOnly := us.Uid == 0 && ui.Mode().Perm()&0o022 == 0
		sticky := us.Uid == 0 && ui.Mode()&os.ModeSticky != 0 && st.Uid == 0
		if !rootOnly && !sticky && !isMounted(string(mounts), d) {
			return up
		}
	}
	return ""
}

// isMounted reports whether something is mounted exactly at p, by the kernel's own list (/proc/self/mountinfo, where a
// space in a path is written as \040).
func isMounted(mountinfo, p string) bool {
	p = strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace(p)
	for _, l := range strings.Split(mountinfo, "\n") {
		if f := strings.Fields(l); len(f) > 4 && f[4] == p {
			return true
		}
	}
	return false
}

// ErrNoScript: the scheduled script is not in the scripts folder.
var ErrNoScript = errors.New("script missing")

// SettingsHash is the hash of the DR settings file, so a change between preview and start is noticed ("" = no file).
// Proven: store_test.go TestSettingsHashSeesAChange (the hash changes; drStart in cmd/guardian compares it).
func SettingsHash(drDir string) string {
	b, err := os.ReadFile(filepath.Join(drDir, "dr.conf"))
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// --- Ids and previews: every start needs a preview the admin has seen ---

// NewID returns a random action id like "a-1f2e3d4c5b6a" (crypto/rand; never taken from a request).
func NewID(prefix string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "-" + hex.EncodeToString(b)
}

// Prepared is what the admin saw on the confirm screen. Start must match it exactly.
type Prepared struct {
	Nonce    string            `json:"-"`
	Request  Request           `json:"request"`
	Decision Decision          `json:"decision"`
	Hashes   map[string]string `json:"hashes"`
	Verdict  string            `json:"verdict"`
	DryID    string            `json:"dry_id,omitempty"`
	Settings string            `json:"settings,omitempty"` // SettingsHash at the preview
	Expires  time.Time         `json:"expires"`
}

// NonceTTL is how long a preview can be started; maxPrepared is how many previews are kept at once.
const NonceTTL = 2 * time.Minute
const maxPrepared = 32

// Nonces holds prepared actions until they are started once or expire.
type Nonces struct {
	mu sync.Mutex
	m  map[string]Prepared
}

// Put stores a preview and gives it a random nonce and an end time. Proven (long nonce, limited number):
// store_test.go TestPreparedPreviewsAreCappedAndLong.
func (n *Nonces) Put(p Prepared, now time.Time) Prepared {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]Prepared{}
	}
	for k, v := range n.m {
		if now.After(v.Expires) {
			delete(n.m, k)
		}
	}
	for len(n.m) >= maxPrepared { // repeated previews never pile up: the oldest goes first
		old := ""
		for k, v := range n.m {
			if old == "" || v.Expires.Before(n.m[old].Expires) {
				old = k
			}
		}
		delete(n.m, old)
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	p.Nonce = "n-" + hex.EncodeToString(b)
	p.Expires = now.Add(NonceTTL)
	n.m[p.Nonce] = p
	return p
}

// Take returns and removes the prepared action (single use). A second tab with the same nonce gets nothing.
// Stops the same confirmation from starting an action twice. Proven: store_test.go TestNoncesSingleUse.
func (n *Nonces) Take(nonce string, now time.Time) (Prepared, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.m[nonce]
	delete(n.m, nonce)
	if !ok || now.After(p.Expires) {
		return Prepared{}, false
	}
	return p, true
}

// CheckTokens compares what the admin typed with what the decision asked for.
// Every word must match exactly, capitals included (spaces around it do not matter), with no extra fields. Proven:
// store_test.go TestCheckTokens.
func CheckTokens(want []Token, typed map[string]string) error {
	if len(typed) > len(want) {
		return errors.New("unexpected confirmation fields")
	}
	for _, t := range want {
		if strings.TrimSpace(typed[t.Key]) != t.Want {
			return fmt.Errorf("type %q exactly to confirm", t.Want)
		}
	}
	return nil
}

// --- History: what ran and how it ended ---

// Record is one line of the action history on the flash (append-only, never pruned).
type Record struct {
	ID           string            `json:"id"`
	Event        string            `json:"event"` // started | finished
	Server       string            `json:"server"`
	Request      Request           `json:"request"`
	Script       string            `json:"script,omitempty"`
	Args         []string          `json:"args,omitempty"`
	At           time.Time         `json:"at"`
	Hashes       map[string]string `json:"hashes,omitempty"`
	HashesEnd    map[string]string `json:"hashes_end,omitempty"`
	Verdict      string            `json:"verdict,omitempty"`
	Evidence     *Evidence         `json:"evidence,omitempty"`
	Notes        []string          `json:"notes,omitempty"`
	Pid          int               `json:"pid,omitempty"`
	PidStart     uint64            `json:"pid_start,omitempty"`
	Exit         *int              `json:"exit,omitempty"`
	Seconds      int               `json:"seconds,omitempty"`
	StillAnswers bool              `json:"still_answers,omitempty"`
	Tail         []string          `json:"tail,omitempty"`  // last lines, redacted
	After        []string          `json:"after,omitempty"` // state re-read after a failed promote/demote
}

// History is the append-only JSON-lines file of action records.
type History struct{ Path string }

// Append adds one record and waits until it is on the flash. The runner writes the "started" record before the script
// runs, and runs nothing when that fails. A line that a power cut left half-written is ended first, or this record would be
// glued to it and lost as well. Proven: store_test.go TestHistoryAfterAHalfLine.
func (h History) Append(r Record) error {
	if err := os.MkdirAll(filepath.Dir(h.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(h.Path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	last := []byte{'\n'}
	if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
		_, _ = f.ReadAt(last, fi.Size()-1)
	}
	if last[0] != '\n' {
		b = append([]byte{'\n'}, b...)
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// All reads every record (oldest first). Damaged lines are skipped, e.g. one cut off by a power cut. Proven:
// store_test.go TestHistoryRuns. A line over 4 MiB ends the reading with an error.
func (h History) All() ([]Record, error) {
	f, err := os.Open(h.Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		var r Record
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.ID != "" {
			out = append(out, r)
		}
	}
	return out, sc.Err()
}

// Run is one action as the page shows it: its start record, its finish record (if any) and its state.
type Run struct {
	Start  Record  `json:"start"`
	Finish *Record `json:"finish,omitempty"`
	State  string  `json:"state"` // running | finished | failed | outcome-unknown
}

// Runs folds the history into runs, newest first. alive tells whether a started run's runner still lives.
// A run whose runner is gone without a "finished" record is "outcome-unknown": nobody knows how it ended. Proven:
// store_test.go TestHistoryRuns.
func Runs(recs []Record, alive func(pid int, start uint64) bool) []Run {
	idx := map[string]int{}
	var runs []Run
	for _, r := range recs {
		switch r.Event {
		case "started":
			idx[r.ID] = len(runs)
			runs = append(runs, Run{Start: r})
		case "finished":
			if i, ok := idx[r.ID]; ok {
				rr := r
				runs[i].Finish = &rr
			}
		}
	}
	for i := range runs {
		switch f := runs[i].Finish; {
		case f != nil && f.Exit != nil && *f.Exit == 0:
			runs[i].State = "finished"
		case f != nil:
			runs[i].State = "failed"
		case runs[i].Start.Pid != 0 && alive(runs[i].Start.Pid, runs[i].Start.PidStart):
			runs[i].State = "running"
		case runs[i].Start.Pid == 0 && time.Since(runs[i].Start.At) < time.Minute:
			runs[i].State = "running" // just started, runner not attached yet
		default:
			runs[i].State = "outcome-unknown"
		}
	}
	for i, j := 0, len(runs)-1; i < j; i, j = i+1, j-1 {
		runs[i], runs[j] = runs[j], runs[i]
	}
	return runs
}

// LastDryRuns returns the newest finished dry run per mode, for the rules.
// A dry run without an exit code is left out, so an interrupted one never allows a promote (untested).
func LastDryRuns(runs []Run, server string) map[string]DryRunResult {
	out := map[string]DryRunResult{}
	for _, r := range runs { // newest first
		if r.Start.Request.Action != DryRun || r.Finish == nil || r.Start.Server != server || r.Finish.Exit == nil {
			continue
		}
		m := r.Start.Request.Mode
		if _, seen := out[m]; seen {
			continue
		}
		out[m] = DryRunResult{ID: r.Start.ID, Mode: m, Finished: r.Finish.At, Exit: *r.Finish.Exit,
			StillAnswers: r.Finish.StillAnswers, Hashes: r.Start.Hashes, Verdict: r.Start.Verdict}
	}
	return out
}

// --- Evidence: is the other server really off? ---

// Check is one evidence line, e.g. {"Direct link ping 192.0.2.1", "answers"}.
type Check struct {
	Name   string `json:"name"`
	Result string `json:"result"` // answers | silent | unknown
	Detail string `json:"detail,omitempty"`
}

// Evidence about the other pair member, shown before a promote (it informs; the scripts decide).
type Evidence struct {
	At      time.Time `json:"at"`
	Checks  []Check   `json:"checks"`
	BMC     string    `json:"bmc"` // on | off | unknown
	BMCAge  string    `json:"bmc_age,omitempty"`
	Verdict string    `json:"verdict"`
	Explain string    `json:"explain"`
}

// Judge turns the checks and the BMC reading into a verdict with a plain-English explanation.
// "Off" counts only when nothing answers; when something does, the verdict is a conflict, which blocks force. Proven:
// store_test.go TestJudge. The caller passes "off" only from a BMC it can trust (provenBMC in
// cmd/guardian/drdaemon.go).
func Judge(e *Evidence) {
	answers := false
	for _, c := range e.Checks {
		if c.Result == "answers" {
			answers = true
		}
	}
	switch {
	case answers && e.BMC == "off":
		e.Verdict, e.Explain = VerdictConflict, "Its BMC says the power is off, yet something still answers for it. Do not force; find out what answers first."
	case answers:
		e.Verdict, e.Explain = VerdictAnswers, "It still answers on the network: it is running."
	case e.BMC == "off":
		e.Verdict, e.Explain = VerdictConfirmedOff, "Nothing answers and its BMC reports the power is off: it is really off."
	default:
		e.Verdict, e.Explain = VerdictUnknown, "Nothing answers, but its power state is not known (its BMC is not read by this server, or does not answer: an iDRAC on a shared network port goes silent with the server's own link). It may be off, or only cut off from the network."
	}
}
