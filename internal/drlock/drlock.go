// drlock.go: the lock file, who may take, renew and release it, and taking it on both servers together.
// Used by the daemon, the DR runner, the scheduled jobs (only to look) and peer-api, all in cmd/guardian. Reads and
// writes the lease file and its .flock file in /var/run/guardian; reads /proc. Untrusted: the lock id and action in a
// peer's request.

// Package drlock is the DR action lock one server holds for itself or for its pair member (M3a).
//
// One lease file per server (tmpfs, so a reboot clears it). Every change happens under an flock on a sidecar file, so
// the daemon, the detached runner and peer-api processes can never both win. Only the holder of a lease (same id AND
// same holder name) can renew or release it; the holder name is never taken from a request body (peer verbs use the
// forced-command caller name).
//
// When is a lease free?
//   - this server's own lease with a runner attached: held exactly as long as the runner or the DR script itself lives
//     (pid + start time);
//   - this server's own lease before the runner starts: held until it expires (short);
//   - a lease held by the pair member: held until it expires, then STALE (the member may still be running), never
//     free: taking it needs an explicit override (typed by the admin).
package drlock

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// --- Names and limits ---

// Actions that may hold the lock. Fixed list: peer verbs naming anything else are refused.
// Proven: drlock_test.go TestValidation.
var Actions = map[string]bool{
	"drill": true, "promote-dry-run": true, "promote": true, "demote": true,
}

// idRE: lock ids travel in a peer command, so no spaces, slashes or shell characters. Proven: drlock_test.go
// TestValidation.
var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// holderRE: a server name, the same rule as the settings (config.ValidID).
var holderRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidID reports whether id is a well-formed action id.
func ValidID(id string) bool { return idRE.MatchString(id) }

// MaxLease is the longest lease one call may ask for. When a holder vanishes, its lease ends within this time: this
// server's own lease (no runner attached) is then free, the pair member's is stale. A lease with a runner attached is
// held for as long as the runner or its script lives, whatever its end time. Proven: drlock_test.go
// TestValidation (the cap), TestExpiry, TestPeerLeaseGoesStaleNotFree.
const MaxLease = 10 * time.Minute

// Lease is the content of the lock file.
type Lease struct {
	ID       string    `json:"id"`
	Action   string    `json:"action"`
	Holder   string    `json:"holder"`
	Acquired time.Time `json:"acquired"`
	Expires  time.Time `json:"expires"`
	Pid      int       `json:"pid,omitempty"`       // runner process (this server's own leases only)
	PidStart uint64    `json:"pid_start,omitempty"` // its start time from /proc/<pid>/stat, so a reused pid never counts
	// The DR script itself (leader of its own process group): the lease stays held while the runner OR this process
	// lives, so a killed runner never frees the lock under a running promote/demote. Proven: drlock_test.go
	// TestScriptGroupHoldsAfterRunnerDies.
	Pgid      int    `json:"pgid,omitempty"`
	PgidStart uint64 `json:"pgid_start,omitempty"`
}

// --- Is the lock held, stale or free? ---

// State of the stored lease as seen now: "" (free), "held" or "stale".
func (s Store) state(l *Lease) string {
	if l == nil {
		return ""
	}
	if l.Pid != 0 {
		// the script itself (its group leader, matched exactly by start time) counts, never leftover children: a
		// background process the script left behind must not hold the lock until a reboot (review r2 2026-12-09)
		if s.alive(l.Pid, l.PidStart) || (l.Pgid != 0 && s.alive(l.Pgid, l.PgidStart)) {
			return "held"
		}
		return ""
	}
	if s.now().Before(l.Expires) {
		return "held"
	}
	if l.Holder != s.Self {
		return "stale"
	}
	return ""
}

// alive asks /proc, or the replacement a test gives.
func (s Store) alive(pid int, start uint64) bool {
	if s.Alive != nil {
		return s.Alive(pid, start)
	}
	return ProcAlive(pid, start)
}

// --- Processes: is this very process still running? ---

// GroupAlive is used to wait briefly for the script's helpers (tee) to finish writing; it never holds the lock.
// It reports whether any process of process group pgid runs that started no earlier than start (the group
// leader's start time: a reused group id from an older process never counts).
func GroupAlive(pgid int, start uint64) bool {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		i := strings.LastIndexByte(string(b), ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(b)[i+1:]) // state ppid pgrp ... starttime(index 19)
		if len(f) < 20 || f[2] != strconv.Itoa(pgid) || f[0] == "Z" || f[0] == "X" {
			continue
		}
		if st, err := strconv.ParseUint(f[19], 10, 64); err == nil && st >= start {
			if pid == pgid { // the leader itself must be the very process recorded
				return st == start
			}
			return true
		}
	}
	return false
}

// ProcAlive reports whether pid runs and started at start (field 22 of /proc/<pid>/stat).
// The start time stops a new process that got the same pid from counting. Proven: drlock_test.go TestProcStartSelf.
func ProcAlive(pid int, start uint64) bool {
	st, ok := ProcStart(pid)
	return ok && st == start
}

// ProcStart reads a process's start time (clock ticks since boot).
func ProcStart(pid int) (uint64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	i := strings.LastIndexByte(string(b), ')') // the command name may contain spaces
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" { // a killed process waiting to be reaped is dead (review 12-09)
		return 0, false
	}
	v, err := strconv.ParseUint(f[19], 10, 64)
	return v, err == nil
}

// --- Refusals ---

// ErrHeld is returned when someone else holds an unexpired lease.
type ErrHeld struct{ Lease Lease }

func (e ErrHeld) Error() string {
	return fmt.Sprintf("DR lock held by %s for %s (%s) until %s", e.Lease.Holder, e.Lease.Action, e.Lease.ID,
		e.Lease.Expires.Format(time.RFC3339))
}

// ErrNotHolder: the caller does not hold this lease, so it may not renew, release or attach to it.
var ErrNotHolder = errors.New("not the holder of this DR lock")

// ErrStale is returned when the pair member's lease expired: it may still be running. Taking over needs override.
type ErrStale struct{ Lease Lease }

func (e ErrStale) Error() string {
	return fmt.Sprintf("DR lock of %s for %s (%s) is stale since %s: %s may still be running; an override is needed",
		e.Lease.Holder, e.Lease.Action, e.Lease.ID, e.Lease.Expires.Format(time.RFC3339), e.Lease.Holder)
}

// --- The lock file ---

// Store is one server's lock file.
type Store struct {
	Path  string                        // e.g. /var/run/guardian/dr.lock
	Self  string                        // this server's name
	Now   func() time.Time              // nil = time.Now
	Alive func(pid int, st uint64) bool // nil = ProcAlive (tests replace it)
}

func (s Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// checkArgs refuses a malformed id, holder or lease length before the file is touched. Proven: drlock_test.go
// TestValidation, TestHolderAcceptsServerNames.
func checkArgs(id, holder string, lease time.Duration) error {
	if !ValidID(id) {
		return errors.New("bad lock id")
	}
	if !holderRE.MatchString(holder) {
		return errors.New("bad holder name")
	}
	if lease <= 0 || lease > MaxLease {
		return errors.New("lease out of range")
	}
	return nil
}

// with runs f under an exclusive flock and writes back what f returns (nil = remove the lease file).
// Reading, deciding and writing are one step under the flock, so two callers never both win. Proven (goroutines, not
// separate processes): drlock_test.go TestConcurrentAcquireOneWins. When f returns an error, nothing is written.
func (s Store) with(f func(cur *Lease) (*Lease, error)) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	lk, err := os.OpenFile(s.Path+".flock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lk.Close()
	if err := syscall.Flock(int(lk.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lk.Fd()), syscall.LOCK_UN) //nolint:errcheck
	cur, err := s.read()
	if err != nil {
		return err
	}
	next, ferr := f(cur)
	if ferr != nil {
		return ferr
	}
	if next == nil {
		if err := os.Remove(s.Path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	// Temp file + rename: a reader never sees half a lease.
	b, _ := json.Marshal(next)
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

// read returns the stored lease (expired or not), nil when none. A damaged file counts as no lease.
// Proven (damaged = free): drlock_test.go TestDamagedFileIsFree.
func (s Store) read() (*Lease, error) {
	b, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l Lease
	if json.Unmarshal(b, &l) != nil || !ValidID(l.ID) {
		return nil, nil
	}
	return &l, nil
}

// --- Take, renew, attach, release ---

// Acquire takes the lock for holder. Taking it again with the same id and holder just extends it. override may take
// over a lease held by someone else (stale, or the pair member's during an emergency), never a live local runner.
// Proven: drlock_test.go TestAcquireRenewRelease, TestPeerLeaseGoesStaleNotFree, TestLocalRunnerHoldsWhileAlive.
// Overriding the pair member's lease before it expired: (untested).
func (s Store) Acquire(id, action, holder string, lease time.Duration, override bool) (Lease, error) {
	if err := checkArgs(id, holder, lease); err != nil {
		return Lease{}, err
	}
	if !Actions[action] {
		return Lease{}, errors.New("unknown action")
	}
	var out Lease
	err := s.with(func(cur *Lease) (*Lease, error) {
		now := s.now()
		mine := cur != nil && cur.ID == id && cur.Holder == holder
		if cur != nil && !mine {
			// A held lease yields only to override, and only when it is the pair member's; a stale one also needs
			// override.
			switch st := s.state(cur); {
			case st == "held" && (cur.Pid != 0 || cur.Holder == s.Self || !override):
				return nil, ErrHeld{*cur}
			case st == "stale" && !override:
				return nil, ErrStale{*cur}
			}
		}
		out = Lease{ID: id, Action: action, Holder: holder, Acquired: now, Expires: now.Add(lease)}
		// The holder asks again: keep the start time and the attached processes.
		if mine {
			out.Acquired, out.Pid, out.PidStart, out.Pgid, out.PgidStart = cur.Acquired, cur.Pid, cur.PidStart, cur.Pgid, cur.PgidStart
		}
		return &out, nil
	})
	return out, err
}

// Renew extends holder's lease. It also works on the holder's own expired lease as long as nobody took it since.
// Proven: drlock_test.go TestAcquireRenewRelease, TestExpiry.
func (s Store) Renew(id, holder string, lease time.Duration) (Lease, error) {
	if err := checkArgs(id, holder, lease); err != nil {
		return Lease{}, err
	}
	var out Lease
	err := s.with(func(cur *Lease) (*Lease, error) {
		if cur == nil || cur.ID != id || cur.Holder != holder {
			return nil, ErrNotHolder
		}
		out = *cur
		out.Expires = s.now().Add(lease)
		return &out, nil
	})
	return out, err
}

// AttachRunner ties this server's own lease to the runner process: from now on it is held while that process lives.
func (s Store) AttachRunner(id, holder string, pid int, start uint64) error {
	return s.with(func(cur *Lease) (*Lease, error) {
		if cur == nil || cur.ID != id || cur.Holder != holder {
			return cur, ErrNotHolder
		}
		c := *cur
		c.Pid, c.PidStart = pid, start
		return &c, nil
	})
}

// AttachGroup records the DR script's process group (Setpgid: pgid = the script's pid) on the runner's lease.
func (s Store) AttachGroup(id, holder string, pgid int, start uint64) error {
	return s.with(func(cur *Lease) (*Lease, error) {
		if cur == nil || cur.ID != id || cur.Holder != holder {
			return cur, ErrNotHolder
		}
		c := *cur
		c.Pgid, c.PgidStart = pgid, start
		return &c, nil
	})
}

// Release frees holder's lease. Releasing a lease that is already gone is fine.
// Only the holder can release it. Proven: drlock_test.go TestAcquireRenewRelease.
func (s Store) Release(id, holder string) error {
	if !ValidID(id) || !holderRE.MatchString(holder) {
		return errors.New("bad lock id or holder")
	}
	return s.with(func(cur *Lease) (*Lease, error) {
		if cur == nil {
			return nil, nil
		}
		if cur.ID != id || cur.Holder != holder {
			return cur, ErrNotHolder
		}
		return nil, nil
	})
}

// Current returns the stored lease and its state ("held" or "stale"); nil when the lock is free.
func (s Store) Current() (*Lease, string, error) {
	var out *Lease
	var st string
	err := s.with(func(cur *Lease) (*Lease, error) {
		if st = s.state(cur); st != "" {
			c := *cur
			out = &c
		}
		return cur, nil
	})
	return out, st, err
}

// --- Both servers: all or nothing ---

// Member is one place a lease has to be taken (this server, or a pair member over the peer link).
type Member interface {
	Name() string
	Acquire(id, action string, lease time.Duration) error
	Release(id string) error
}

// AcquireAll takes the lease on every member in name order, all-or-nothing: on the first refusal, everything already
// taken is released again and the refusal is returned.
// The fixed order makes two servers that start at the same time compete for the same first lock, so they never hold
// one each. Proven (order and release): drlock_test.go TestAcquireAllOrderAndRollback.
// The member that failed is asked to release too: it may have taken the lease and only its "yes" got lost, which would
// leave a stale lock there. Somebody else's lease is never touched by this: Release checks the id and the holder. Proven:
// drlock_test.go TestLostAnswerIsGivenBack.
func AcquireAll(members []Member, id, action string, lease time.Duration) error {
	sorted := append([]Member(nil), members...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j].Name() < sorted[j-1].Name(); j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	var taken []Member
	for _, m := range sorted {
		if err := m.Acquire(id, action, lease); err != nil {
			_ = m.Release(id)
			for k := len(taken) - 1; k >= 0; k-- {
				_ = taken[k].Release(id)
			}
			return fmt.Errorf("%s: %w", m.Name(), err)
		}
		taken = append(taken, m)
	}
	return nil
}
