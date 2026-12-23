// drlock_test.go: tests who may take, renew, release and override the DR lock, with a fake clock and fake processes.
// The lock file is in a temp folder; no DR script runs.

package drlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// store is the lock of server srv-b with a clock the test moves.
func store(t *testing.T, now *time.Time) Store {
	return Store{Path: filepath.Join(t.TempDir(), "dr.lock"), Self: "srv-b", Now: func() time.Time { return *now }}
}

// --- One holder at a time ---

func TestAcquireRenewRelease(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := store(t, &now)
	if _, err := s.Acquire("a1", "drill", "srv-b", 5*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	var held ErrHeld
	if _, err := s.Acquire("b1", "promote", "srv-a", 5*time.Minute, false); !errors.As(err, &held) || held.Lease.Holder != "srv-b" {
		t.Fatalf("second holder must be refused, got %v", err)
	}
	if _, err := s.Acquire("a1", "drill", "srv-a", 5*time.Minute, false); !errors.As(err, &held) {
		t.Fatal("same id from another holder must be refused (no holder spoofing by id)")
	}
	if _, err := s.Renew("a1", "srv-a", time.Minute); !errors.Is(err, ErrNotHolder) {
		t.Fatal("renew by another holder must fail")
	}
	if err := s.Release("a1", "srv-a"); !errors.Is(err, ErrNotHolder) {
		t.Fatal("release by another holder must fail")
	}
	if c, _, _ := s.Current(); c == nil || c.ID != "a1" {
		t.Fatal("lease must survive a refused release")
	}
	now = now.Add(4 * time.Minute)
	if _, err := s.Renew("a1", "srv-b", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute) // 8 min after start: still held thanks to the renew
	if _, err := s.Acquire("b1", "promote", "srv-a", time.Minute, false); err == nil {
		t.Fatal("renewed lease must still block")
	}
	if err := s.Release("a1", "srv-b"); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := s.Current(); c != nil {
		t.Fatal("released lease must be gone")
	}
	if err := s.Release("a1", "srv-b"); err != nil {
		t.Fatal("releasing twice is fine")
	}
}

// This server's own lease (no runner attached) is free once it expires; the old holder cannot come back after that.
func TestExpiry(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := store(t, &now)
	if _, err := s.Acquire("a1", "drill", "srv-b", time.Minute, false); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Second)
	if c, _, _ := s.Current(); c != nil {
		t.Fatal("expired lease counts as free")
	}
	if _, err := s.Renew("a1", "srv-b", time.Minute); err != nil {
		t.Fatal("holder may renew its own expired lease while nobody took it")
	}
	now = now.Add(2 * time.Minute)
	if _, err := s.Acquire("b1", "promote", "srv-a", time.Minute, false); err != nil {
		t.Fatal("expired lease must be takeable:", err)
	}
	if _, err := s.Renew("a1", "srv-b", time.Minute); !errors.Is(err, ErrNotHolder) {
		t.Fatal("old holder must not renew after someone else took it")
	}
}

// Malformed ids, holders and lease lengths and unknown actions are refused.
func TestValidation(t *testing.T) {
	now := time.Now()
	s := store(t, &now)
	for _, c := range []struct {
		id, action, holder string
		lease              time.Duration
	}{
		{"A1", "drill", "u1", time.Minute}, {"a 1", "drill", "u1", time.Minute}, {"a1", "rm", "u1", time.Minute},
		{"a1", "drill", "../x", time.Minute}, {"a1", "drill", "u1", 0}, {"a1", "drill", "u1", 11 * time.Minute},
		{"", "drill", "u1", time.Minute},
	} {
		if _, err := s.Acquire(c.id, c.action, c.holder, c.lease, false); err == nil {
			t.Errorf("accepted bad input %+v", c)
		}
	}
}

func TestDamagedFileIsFree(t *testing.T) {
	now := time.Now()
	s := store(t, &now)
	if err := os.WriteFile(s.Path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Acquire("a1", "drill", "u1", time.Minute, false); err != nil {
		t.Fatal(err)
	}
}

// Twenty callers at once: only one id ends up with the lock.
func TestConcurrentAcquireOneWins(t *testing.T) {
	now := time.Now()
	s := store(t, &now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := []string{"a1", "b2", "c3", "d4", "e5"}[i%5]
			if _, err := s.Acquire(id+"x", "drill", "holder"+id, time.Minute, false); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	// the same id+holder may re-take its own lease, so up to 4 calls of the winning id succeed; exactly one id wins
	c, _, _ := s.Current()
	if c == nil || wins < 1 || wins > 4 {
		t.Fatalf("wins=%d current=%v", wins, c)
	}
}

// --- Both servers: all or nothing ---

// fakeMember is a server that grants or refuses the lock and logs the calls.
type fakeMember struct {
	name   string
	refuse bool
	lost   bool // takes the lock, but its answer never arrives
	held   bool
	log    *[]string
}

func (f *fakeMember) Name() string { return f.name }
func (f *fakeMember) Acquire(id, action string, _ time.Duration) error {
	*f.log = append(*f.log, "acquire "+f.name)
	if f.refuse {
		return errors.New("held")
	}
	f.held = true
	if f.lost {
		return errors.New("timed out")
	}
	return nil
}
func (f *fakeMember) Release(id string) error {
	*f.log = append(*f.log, "release "+f.name)
	f.held = false
	return nil
}

// Locks are taken in name order; one refusal gives back what was already taken.
func TestAcquireAllOrderAndRollback(t *testing.T) {
	var log []string
	a := &fakeMember{name: "srv-a", log: &log}
	b := &fakeMember{name: "srv-b", refuse: true, log: &log}
	if err := AcquireAll([]Member{b, a}, "x1", "promote", time.Minute); err == nil {
		t.Fatal("must fail when one member refuses")
	}
	if got := strings.Join(log, ", "); got != "acquire srv-a, acquire srv-b, release srv-b, release srv-a" {
		t.Fatalf("order/rollback wrong: %v", log)
	}
	if a.held {
		t.Fatal("partial lock must be released")
	}
	log = nil
	b.refuse = false
	if err := AcquireAll([]Member{b, a}, "x1", "promote", time.Minute); err != nil || !a.held || !b.held {
		t.Fatal("both should be held", err)
	}
}

// A server that took the lock but whose answer got lost must not keep it: only OVERRIDE or a reboot would clear it.
func TestLostAnswerIsGivenBack(t *testing.T) {
	var log []string
	a, b := &fakeMember{name: "srv-a", log: &log}, &fakeMember{name: "srv-b", lost: true, log: &log}
	if err := AcquireAll([]Member{a, b}, "x1", "drill", time.Minute); err == nil {
		t.Fatal("a lost answer is not a yes")
	}
	if a.held || b.held {
		t.Fatalf("lock left behind: srv-a %v, srv-b %v (%v)", a.held, b.held, log)
	}
}

// --- Stale leases and running processes ---

// The pair member may still be running after its lease expired, so only override takes it.
func TestPeerLeaseGoesStaleNotFree(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := store(t, &now) // Self = srv-b
	if _, err := s.Acquire("p1", "promote", "srv-a", 5*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	l, st, _ := s.Current()
	if l == nil || st != "stale" {
		t.Fatalf("peer lease must be stale, got %v %q", l, st)
	}
	var stale ErrStale
	if _, err := s.Acquire("d1", "drill", "srv-b", time.Minute, false); !errors.As(err, &stale) {
		t.Fatalf("stale lease must not be free: %v", err)
	}
	if _, err := s.Acquire("d1", "drill", "srv-b", time.Minute, true); err != nil {
		t.Fatal("override must take a stale lease:", err)
	}
}

// A live runner holds the lock past its lease and cannot be overridden by anyone.
func TestLocalRunnerHoldsWhileAlive(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := store(t, &now)
	alive := true
	s.Alive = func(pid int, st uint64) bool { return alive && pid == 42 && st == 7 }
	if _, err := s.Acquire("r1", "promote", "srv-b", time.Minute, false); err != nil {
		t.Fatal(err)
	}
	if err := s.AttachRunner("r1", "srv-b", 42, 7); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Hour) // far past the lease: the live runner still holds it
	if _, err := s.Acquire("x1", "drill", "srv-b", time.Minute, true); err == nil {
		t.Fatal("a live local runner can never be overridden")
	}
	if _, err := s.Acquire("x1", "drill", "srv-a", time.Minute, true); err == nil {
		t.Fatal("not by the peer either")
	}
	alive = false
	if _, err := s.Acquire("x1", "drill", "srv-b", time.Minute, false); err != nil {
		t.Fatal("dead runner frees the lock:", err)
	}
	if err := s.AttachRunner("zz", "srv-b", 1, 1); !errors.Is(err, ErrNotHolder) {
		t.Fatal("attach to someone else's lease must fail")
	}
}

func TestProcStartSelf(t *testing.T) {
	st, ok := ProcStart(os.Getpid())
	if !ok || !ProcAlive(os.Getpid(), st) || ProcAlive(os.Getpid(), st+1) {
		t.Fatal("ProcStart/ProcAlive on own pid")
	}
}

// With the runner killed, the running DR script still holds the lock.
func TestScriptGroupHoldsAfterRunnerDies(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := store(t, &now)
	runner, group := true, true
	s.Alive = func(pid int, st uint64) bool { return (runner && pid == 42) || (group && pid == 43 && st == 9) }
	if _, err := s.Acquire("r1", "promote", "srv-b", time.Minute, false); err != nil {
		t.Fatal(err)
	}
	if err := s.AttachRunner("r1", "srv-b", 42, 7); err != nil {
		t.Fatal(err)
	}
	if err := s.AttachGroup("r1", "srv-b", 43, 9); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Acquire("r1", "promote", "guardian2", time.Minute, false); err == nil {
		t.Fatal("other holder must not take it")
	}
	if l, err := s.Acquire("r1", "promote", "srv-b", time.Minute, false); err != nil || l.Pgid != 43 {
		t.Fatal("renewing by the holder keeps the script's group:", l, err)
	}
	runner = false // runner killed, the promote script still runs
	if _, err := s.Acquire("x1", "demote", "srv-b", time.Minute, true); err == nil {
		t.Fatal("a running script must keep the lock even with the runner dead")
	}
	group = false
	if _, err := s.Acquire("x1", "drill", "srv-b", time.Minute, false); err != nil {
		t.Fatal("runner and script gone frees the lock:", err)
	}
	if err := s.AttachGroup("zz", "srv-b", 1, 1); !errors.Is(err, ErrNotHolder) {
		t.Fatal("attach to someone else's lease must fail")
	}
}

// Every server name the settings accept must work as a lock holder.
func TestHolderAcceptsServerNames(t *testing.T) {
	for _, n := range []string{"Tower", "srv_a", "nas.home", "a"} {
		if err := checkArgs("a1", n, time.Minute); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, n := range []string{"", "-x", "a b", "a;id", "../x"} {
		if checkArgs("a1", n, time.Minute) == nil {
			t.Errorf("accepted %q", n)
		}
	}
}
