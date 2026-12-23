// Tests for the pair member's DR lock (drfacts.go): it is given back even when the link breaks at the wrong moment.
// The other server is a real lock file in a temp folder, asked through a function instead of SSH.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/drlock"
)

// fakePeer answers lock requests like peerDR does. down: no answer and nothing happens; lost: it happens, but the
// answer never arrives.
type fakePeer struct {
	st         drlock.Store
	down, lost bool
}

func (p *fakePeer) call(ctx context.Context, args ...string) ([]byte, error) {
	if ctx.Err() != nil || p.down {
		return nil, errors.New("timed out")
	}
	var err error
	switch args[1] {
	case "acquire":
		_, err = p.st.Acquire(args[2], args[3], "alpha", drLease, false)
	case "release":
		err = p.st.Release(args[2], "alpha")
	}
	if p.lost {
		return nil, errors.New("timed out")
	}
	r := lockReply{OK: err == nil}
	if err != nil {
		r.Error = err.Error()
	}
	b, _ := json.Marshal(r)
	return b, nil
}

func (p *fakePeer) free(t *testing.T) bool {
	t.Helper()
	l, _, err := p.st.Current()
	if err != nil {
		t.Fatal(err)
	}
	return l == nil
}

func lockPair(t *testing.T) (*fakePeer, peerLockMember) {
	p := &fakePeer{st: drlock.Store{Path: filepath.Join(t.TempDir(), "dr.lock"), Self: "beta"}}
	cfg := &config.Config{ThisServer: "alpha"}
	cfg.DR.PairPeer = "beta"
	return p, peerLockMember{ctx: context.Background(), cfg: cfg, notes: t.TempDir(), call: p.call}
}

func notes(m peerLockMember) int { f, _ := filepath.Glob(m.unlockNote("*")); return len(f) }

const lockID = "a-0123456789ab"

// The link breaks before the lock is given back: the daemon does it later, exactly once.
func TestPeerLockIsGivenBackLater(t *testing.T) {
	p, m := lockPair(t)
	if err := m.Acquire(lockID, "drill", 0); err != nil || notes(m) != 0 {
		t.Fatalf("normal acquire: %v, %d notes", err, notes(m))
	}
	p.down = true
	if err := m.Release(lockID); err == nil {
		t.Fatal("release without a link reported as done")
	}
	later := time.Now().Add(2 * time.Minute)
	retryUnlocks(m, later)
	if p.free(t) || notes(m) != 1 {
		t.Fatalf("still down: free=%v notes=%d", p.free(t), notes(m))
	}
	p.down = false
	retryUnlocks(m, later)
	if !p.free(t) || notes(m) != 0 {
		t.Fatalf("link is back: free=%v notes=%d", p.free(t), notes(m))
	}
}

// "Yes, taken" gets lost, and so does the first release: the other server must still end up free. The note stays for a
// minute even after a good release, because the lost request itself may arrive late.
func TestLateAcquireIsGivenBackToo(t *testing.T) {
	p, m := lockPair(t)
	p.lost = true
	if err := drlock.AcquireAll([]drlock.Member{m}, lockID, "drill", drLease); err == nil {
		t.Fatal("a lost answer is not a yes")
	}
	p.lost = false
	if _, err := p.st.Acquire(lockID, "drill", "alpha", drLease, false); err != nil { // the request arrives after all
		t.Fatal(err)
	}
	retryUnlocks(m, time.Now())
	if notes(m) != 1 {
		t.Fatal("note dropped too early")
	}
	retryUnlocks(m, time.Now().Add(2*time.Minute))
	if !p.free(t) || notes(m) != 0 {
		t.Fatalf("free=%v notes=%d", p.free(t), notes(m))
	}
}

// The time of the start request is used up: giving back must not fail because of that.
func TestReleaseHasItsOwnTime(t *testing.T) {
	p, m := lockPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	m.ctx = ctx
	if err := m.Acquire(lockID, "drill", 0); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := m.Release(lockID); err != nil || !p.free(t) {
		t.Fatalf("release after the time ran out: %v, free=%v", err, p.free(t))
	}
}

// A note never frees somebody else's lock, and a note for a server that is no longer the pair member is dropped.
func TestUnlockNoteFreesNothingElse(t *testing.T) {
	p, m := lockPair(t)
	if _, err := p.st.Acquire("a-ffffffffffff", "promote", "beta", drLease, false); err != nil {
		t.Fatal(err)
	}
	m.writeUnlockNote(lockID)
	retryUnlocks(m, time.Now().Add(2*time.Minute))
	if p.free(t) || notes(m) != 0 {
		t.Fatalf("free=%v notes=%d", p.free(t), notes(m))
	}
	m.writeUnlockNote(lockID)
	if err := os.WriteFile(m.unlockNote(lockID), []byte("gamma\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.down = true
	retryUnlocks(m, time.Now().Add(2*time.Minute))
	if notes(m) != 0 {
		t.Fatal("note for another server kept")
	}
}

// No answer to "take the lock": the release that follows gets only a few seconds, or the page would wait twice as long.
func TestRefusedStartDoesNotWaitTwice(t *testing.T) {
	_, m := lockPair(t)
	starting := true
	m.call = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[1] == "release" && starting {
			if end, ok := ctx.Deadline(); !ok || time.Until(end) > releaseAgain {
				t.Error("the release after a lost answer has no short limit")
			}
		}
		return nil, errors.New("timed out")
	}
	if err := drlock.AcquireAll([]drlock.Member{m}, lockID, "drill", drLease); err == nil || notes(m) != 1 {
		t.Fatalf("%v, %d notes", err, notes(m))
	}
	starting = false
	retryUnlocks(m, time.Now().Add(29*24*time.Hour))
	if notes(m) != 1 {
		t.Fatal("given up too early")
	}
	retryUnlocks(m, time.Now().Add(31*24*time.Hour))
	if notes(m) != 0 {
		t.Fatal("repeats for ever")
	}
}
