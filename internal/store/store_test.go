// Tests that a full disk never costs history. A link to /dev/full in the place of the temp file stands for the full disk.

package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

func TestFullDiskKeepsTheHistory(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}
	dir, now := t.TempDir(), time.Now()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := s.AppendPower("srv-a", model.PowerSample{T: now.Add(-time.Duration(i) * time.Hour), Watts: 100}); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(dir, "jobs.jsonl")
	if err := os.WriteFile(log, []byte("{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n{\"n\":4}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(dir, "power", "srv-a.jsonl"), log} {
		if err := os.Symlink("/dev/full", f+".tmp"); err != nil {
			t.Fatal(err)
		}
	}
	s.PrunePower(now)
	if ps, err := s.Power("srv-a", now.Add(-PowerKeep)); err != nil || len(ps) != 50 {
		t.Errorf("power history after a prune on a full disk: %d of 50 readings (%v)", len(ps), err)
	}
	if err := s.AppendLine("jobs.jsonl", map[string]int{"n": 5}, 10); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(log); len(b) < 5*8 {
		t.Errorf("log lost its older lines: %q", b)
	}
}

// Without trouble, readings older than a week go and the rest stays.
func TestPrunePower(t *testing.T) {
	now := time.Now()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, age := range []time.Duration{8 * 24 * time.Hour, time.Hour} {
		if err := s.AppendPower("srv-a", model.PowerSample{T: now.Add(-age), Watts: 100}); err != nil {
			t.Fatal(err)
		}
	}
	s.PrunePower(now)
	if ps, err := s.Power("srv-a", time.Time{}); err != nil || len(ps) != 1 {
		t.Fatalf("%v %v", ps, err)
	}
}
