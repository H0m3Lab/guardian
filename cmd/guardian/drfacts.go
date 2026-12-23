// What one server says about itself for DR actions, and the DR lock on both servers.
//
// Used on this server (daemon, runner) and, through peer-api, by the pair member. Reads the role file, the DR scripts and
// `docker ps`; talks to the pair member over the SSH peer link; writes this server's lock file. Untrusted input: the
// pair member's replies, and the lock requests it sends.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drlock"
	"github.com/H0m3Lab/guardian/internal/peer"
)

const (
	drLockPath  = "/var/run/guardian/dr.lock"
	drRunDir    = "/var/run/guardian/actions" // root-only run specs (RAM)
	drRAMLogDir = "/var/log/guardian/actions" // full redacted output (RAM)
	drLease     = 5 * time.Minute             // fixed; renewed every minute by the runner
)

// --- Where things are ---

// drLock is this server's own lock file.
func drLock(cfg *config.Config) drlock.Store {
	return drlock.Store{Path: drLockPath, Self: cfg.ThisServer}
}

// drHistory is the action history on the flash, so it is still there after a reboot.
func drHistory(pluginDir string) dr.History {
	return dr.History{Path: filepath.Join(pluginDir, "actions.jsonl")}
}

// drDir is the folder with role and dr.conf.
func drDir(cfg *config.Config) string {
	if cfg.DR.DRDir != "" {
		return cfg.DR.DRDir
	}
	return config.DefaultDRDir
}

// --- This server's facts ---

// MemberFacts is what one pair member reports about itself for DR actions (fresh, never cached).
type MemberFacts struct {
	Server         string            `json:"server"`
	Role           string            `json:"role"`
	Hashes         map[string]string `json:"hashes,omitempty"`
	ScriptsProblem string            `json:"scripts_problem,omitempty"`
	Containers     int               `json:"containers"` // -1 = Docker not running
	At             time.Time         `json:"at"`
}

// readRole reads the role file. Missing or any other text is "unknown", which no action accepts as this server's role.
// Proven: gate_test.go TestDrill, TestDemoteCases (a wrong role is refused; "unknown" itself: untested).
func readRole(cfg *config.Config) string {
	b, err := os.ReadFile(filepath.Join(drDir(cfg), "role"))
	if err != nil {
		return "unknown"
	}
	r := strings.TrimSpace(string(b))
	switch r {
	case "primary", "standby", "fenced":
		return r
	}
	return "unknown"
}

// countContainers returns the running containers, -1 when Docker does not answer.
func countContainers() int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := helper(ctx, "docker", "ps", "-q").Output()
	if err != nil {
		return -1
	}
	return len(strings.Fields(string(out)))
}

// localMemberFacts reads everything now. Unusable scripts give a reason instead of hashes; the rules then refuse.
func localMemberFacts(cfg *config.Config) MemberFacts {
	m := MemberFacts{Server: cfg.ThisServer, Role: readRole(cfg), Containers: countContainers(), At: time.Now().UTC()}
	h, err := dr.CheckScripts(cfg.DR.ScriptsDir)
	if err != nil {
		m.ScriptsProblem = err.Error()
	} else {
		m.Hashes = h
	}
	return m
}

// --- The pair member's facts, over the peer link ---

// peerCall runs one peer-api request against the pair member, trying all its addresses (fresh).
func peerCall(ctx context.Context, cfg *config.Config, paths peer.Paths, budget time.Duration, args ...string) ([]byte, []string, error) {
	p, ok := cfg.Peer(cfg.DR.PairPeer)
	if !ok {
		return nil, nil, fmt.Errorf("pair member %q is not paired", cfg.DR.PairPeer)
	}
	r, err := peer.Call(ctx, paths, p.Name, p.Addresses, budget, nil, append([]string{"v1"}, args...)...)
	return r.Body, r.Tried, err
}

// peerMemberFacts asks the pair member for the same facts. The reply must carry its name, or an address that moved to
// another server could answer for it (untested).
func peerMemberFacts(ctx context.Context, cfg *config.Config, paths peer.Paths) (*MemberFacts, []string, error) {
	b, tried, err := peerCall(ctx, cfg, paths, 25*time.Second, "dr-facts")
	if err != nil {
		return nil, tried, err
	}
	var m MemberFacts
	if err := json.Unmarshal(b, &m); err != nil || m.Server != cfg.DR.PairPeer {
		return nil, tried, fmt.Errorf("unexpected reply from %s", cfg.DR.PairPeer)
	}
	return &m, tried, nil
}

// --- DR lock: this server and the pair member ---

// lockReply is the answer to a lock request; Error is in plain words.
type lockReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// peerLockMember is the pair member as a drlock.Member (its lease is taken over the peer link).
type peerLockMember struct {
	ctx   context.Context
	cfg   *config.Config
	paths peer.Paths
	notes string                                                    // the plugin folder; notes of locks to give back go in its actions folder
	call  func(ctx context.Context, args ...string) ([]byte, error) // nil = over the peer link (tests replace it)
}

// lockRefused is a "no" from the other server itself. Any other error means its answer is not known.
type lockRefused string

func (e lockRefused) Error() string { return string(e) }

func (m peerLockMember) Name() string { return m.cfg.DR.PairPeer }

// op sends one lock request. A refusal and a broken link both come back as an error, so neither counts as locked.
func (m peerLockMember) op(args ...string) error {
	call := m.call
	if call == nil {
		call = func(ctx context.Context, args ...string) ([]byte, error) {
			b, _, err := peerCall(ctx, m.cfg, m.paths, 20*time.Second, args...)
			return b, err
		}
	}
	b, err := call(m.ctx, append([]string{"lock"}, args...)...)
	if err != nil {
		return err
	}
	var r lockReply
	if json.Unmarshal(b, &r) != nil {
		return fmt.Errorf("unexpected lock reply")
	}
	if !r.OK {
		return lockRefused(r.Error)
	}
	return nil
}

// --- Giving the pair member's lock back, also when the link is down ---
//
// A lock the other server never hears back about would show there as stale, and only OVERRIDE or a reboot would clear it.
// So each release is noted on the flash first, and the daemon repeats it until the other server has answered. Safe to
// repeat: the other server frees only the lease with this id, and an id is used once.

// unlockNote is the file that says "this lock on the pair member still has to be given back". It holds that server's name.
func (m peerLockMember) unlockNote(id string) string {
	return filepath.Join(m.notes, "actions", id+".unlock")
}

func (m peerLockMember) writeUnlockNote(id string) {
	p := m.unlockNote(id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	if err := os.WriteFile(p, []byte(m.Name()+"\n"), 0o600); err != nil {
		appendLog("DR lock %s on %s: note not written: %v", id, m.Name(), err)
	}
}

// answered: the other server itself said yes or no, so there is nothing left to repeat.
func answered(err error) bool {
	var no lockRefused
	return err == nil || errors.As(err, &no)
}

// unlockSettle: a request whose answer got lost can still arrive a little later, so a note younger than this is kept for
// one more release. Longer than one lock request can take.
const unlockSettle = time.Minute

// unlockGiveUp ends the repeating for a server that never answers properly again. A server that was off meanwhile has lost
// the lock anyway: it is in RAM.
const unlockGiveUp = 30 * 24 * time.Hour

// retryUnlocks gives back the locks that are still noted. The daemon calls it every minute.
// Proven: lock_test.go TestPeerLockIsGivenBackLater, TestLateAcquireIsGivenBackToo.
func retryUnlocks(m peerLockMember, now time.Time) {
	files, _ := filepath.Glob(m.unlockNote("*"))
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".unlock")
		b, err := os.ReadFile(f)
		fi, serr := os.Stat(f)
		if err != nil || serr != nil {
			continue
		}
		if !drlock.ValidID(id) || strings.TrimSpace(string(b)) != m.Name() { // paired with another server since
			_ = os.Remove(f)
			continue
		}
		age := now.Sub(fi.ModTime())
		if age >= 0 && age < unlockSettle {
			continue
		}
		if age > unlockGiveUp {
			_ = os.Remove(f)
			appendLog("DR lock %s on %s: no answer for 30 days, not tried again", id, m.Name())
			continue
		}
		if err := m.op("release", id); answered(err) {
			_ = os.Remove(f)
			appendLog("DR lock %s on %s given back: %s", id, m.Name(), errOrOK(err))
		}
	}
}

// The lease length is not sent: the other server uses its own fixed one.
func (m peerLockMember) Acquire(id, action string, _ time.Duration) error {
	err := m.op("acquire", id, action)
	if !answered(err) { // it may have the lock, or still take it when the request arrives late
		m.writeUnlockNote(id)
	}
	return err
}

// releaseAgain is how long a release may take right after the other server failed to answer: enough when only its answer
// got lost, and the admin does not wait long for the refusal when the link is down. The note covers the rest.
const releaseAgain = 5 * time.Second

// Release gives the lock back now; when the other server does not answer, the note makes the daemon repeat it.
// It has its own time: the request that took the lock may be the one that used all of m.ctx. Proven: lock_test.go
// TestReleaseHasItsOwnTime, TestRefusedStartDoesNotWaitTwice.
func (m peerLockMember) Release(id string) error {
	_, err := os.Stat(m.unlockNote(id))
	noted := err == nil
	if !noted {
		m.writeUnlockNote(id) // before trying, so a crash right here loses nothing
	}
	m.ctx = context.WithoutCancel(m.ctx)
	if noted {
		ctx, cancel := context.WithTimeout(m.ctx, releaseAgain)
		defer cancel()
		m.ctx = ctx
	}
	err = m.op("release", id)
	if answered(err) && !noted {
		_ = os.Remove(m.unlockNote(id))
	}
	return err
}
func (m peerLockMember) Renew(id string) error { return m.op("renew", id) }

// localLockMember is this server's own lease.
// override means the admin typed OVERRIDE to take over an expired lock of the pair member.
type localLockMember struct {
	st       drlock.Store
	override bool
}

func (m localLockMember) Name() string { return m.st.Self }
func (m localLockMember) Acquire(id, action string, lease time.Duration) error {
	_, err := m.st.Acquire(id, action, m.st.Self, lease, m.override)
	return err
}
func (m localLockMember) Release(id string) error { return m.st.Release(id, m.st.Self) }

// --- Answering the pair member (peer-api) ---

// peerDR serves the DR verbs of peer-api: dr-facts for any paired caller (read-only), lock verbs only for the DR
// pair member. The holder is always the forced-command caller name.
// A refused lock is a normal answer (ok:false, exit 0), so the other side can show the reason.
func peerDR(cfg *config.Config, caller string, req peer.Request, out io.Writer) int {
	enc := json.NewEncoder(out)
	switch req.Verb {
	case "dr-facts":
		_ = enc.Encode(localMemberFacts(cfg))
		return 0
	case "lock":
		// Stops any other paired server from blocking DR here. (untested)
		if cfg.DR.PairPeer == "" || caller != cfg.DR.PairPeer {
			appendLog("peer-api: refused lock %s from %s (not the DR pair member)", req.LockOp, caller)
			_ = enc.Encode(lockReply{Error: "only the DR pair member may use this server's DR lock"})
			return 0
		}
		st := drLock(cfg)
		var err error
		switch req.LockOp {
		// override is always false: a remote server can never take over a lock here. A name in the request cannot stand in
		// for the caller either. Proven: drlock_test.go TestAcquireRenewRelease (holder check).
		case "acquire":
			_, err = st.Acquire(req.ID, req.Action, caller, drLease, false)
		case "renew":
			_, err = st.Renew(req.ID, caller, drLease)
		case "release":
			err = st.Release(req.ID, caller)
		}
		appendLog("peer-api: lock %s %s by %s: %v", req.LockOp, req.ID, caller, errOrOK(err))
		if err != nil {
			_ = enc.Encode(lockReply{Error: err.Error()})
			return 0
		}
		_ = enc.Encode(lockReply{OK: true})
		return 0
	}
	return 1
}

// errOrOK is the result as one word or sentence for the log.
func errOrOK(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}
