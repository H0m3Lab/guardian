// store_test.go: tests the script checks, one-time previews, typed confirmation, action history and evidence verdict.
// Works in temp folders. The ownership tests need root and are skipped without it.

package dr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeScripts fills dir with a small, valid set of DR scripts that load standby-lib.sh from dir.
func writeScripts(t *testing.T, dir string) {
	for _, n := range ScriptNames {
		body := "#!/bin/bash\necho " + n + "\n"
		if n == "promote.sh" || n == "demote.sh" || n == "standby-verify.sh" {
			body = "#!/bin/bash\n. " + dir + "/standby-lib.sh\necho " + n + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// --- Script checks ---

// Refused: a group-writable script, a library from another folder, a missing script, a relative folder.
func TestCheckScripts(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("ownership check needs root (the build container runs as root)")
	}
	d := t.TempDir()
	writeScripts(t, d)
	h, err := CheckScripts(d)
	if err != nil || len(h) != len(ScriptNames) {
		t.Fatalf("%v %v", h, err)
	}
	os.Chmod(filepath.Join(d, "demote.sh"), 0o775)
	if _, err := CheckScripts(d); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatal("group-writable must be refused", err)
	}
	os.Chmod(filepath.Join(d, "demote.sh"), 0o755)
	other := t.TempDir()
	writeScripts(t, other)
	os.WriteFile(filepath.Join(d, "promote.sh"), []byte("#!/bin/bash\n. "+other+"/standby-lib.sh\n"), 0o755)
	if _, err := CheckScripts(d); err == nil || !strings.Contains(err.Error(), "another folder") {
		t.Fatal("scripts sourcing a lib elsewhere must be refused", err)
	}
	os.Remove(filepath.Join(d, "promote.sh"))
	if _, err := CheckScripts(d); err == nil {
		t.Fatal("missing script")
	}
	if _, err := CheckScripts("relative"); err == nil {
		t.Fatal("relative dir")
	}
}

// --- Previews and typed words ---

func TestNoncesSingleUse(t *testing.T) {
	var n Nonces
	p := n.Put(Prepared{Request: Request{Action: Drill}}, t0)
	if _, ok := n.Take(p.Nonce, t0.Add(time.Second)); !ok {
		t.Fatal("first take")
	}
	if _, ok := n.Take(p.Nonce, t0.Add(time.Second)); ok {
		t.Fatal("second tab must fail (single use)")
	}
	p = n.Put(Prepared{}, t0)
	if _, ok := n.Take(p.Nonce, t0.Add(3*time.Minute)); ok {
		t.Fatal("expired nonce")
	}
	if _, ok := n.Take("n-nothere", t0); ok {
		t.Fatal("unknown nonce")
	}
}

func TestCheckTokens(t *testing.T) {
	want := []Token{{Key: "name", Want: "srv-b"}, {Key: "force", Want: "FORCE"}}
	if CheckTokens(want, map[string]string{"name": "srv-b", "force": "FORCE"}) != nil {
		t.Fatal("exact match")
	}
	for _, typed := range []map[string]string{
		{"name": "srv-b"}, {"name": "SRV-B", "force": "FORCE"}, {"name": "srv-b", "force": "force"},
		{"name": "srv-b", "force": "FORCE", "extra": "x"},
	} {
		if CheckTokens(want, typed) == nil {
			t.Fatalf("accepted %v", typed)
		}
	}
}

// --- History and evidence ---

// Four runs: finished, still running, runner gone, failed. A damaged line at the end must not hide them.
func TestHistoryRuns(t *testing.T) {
	h := History{Path: filepath.Join(t.TempDir(), "actions.jsonl")}
	zero, one := 0, 1
	h.Append(Record{ID: "a-1", Event: "started", Server: "srv-b", Request: Request{Action: DryRun, Mode: "emergency"}, At: t0, Hashes: hs, Verdict: VerdictUnknown, Pid: 10, PidStart: 1})
	h.Append(Record{ID: "a-1", Event: "finished", At: t0.Add(time.Minute), Exit: &one, StillAnswers: true})
	h.Append(Record{ID: "a-2", Event: "started", Server: "srv-b", Request: Request{Action: Drill}, At: t0.Add(2 * time.Minute), Pid: 11, PidStart: 2})
	h.Append(Record{ID: "a-3", Event: "started", Server: "srv-b", Request: Request{Action: Drill}, At: t0.Add(3 * time.Minute), Pid: 12, PidStart: 3})
	h.Append(Record{ID: "a-4", Event: "started", Server: "srv-b", Request: Request{Action: DryRun, Mode: "emergency"}, At: t0.Add(4 * time.Minute), Hashes: hs, Pid: 13, PidStart: 4})
	h.Append(Record{ID: "a-4", Event: "finished", At: t0.Add(5 * time.Minute), Exit: &zero})
	os.WriteFile(h.Path+".x", nil, 0o600)
	f, _ := os.OpenFile(h.Path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("{damaged\n")
	f.Close()
	recs, err := h.All()
	if err != nil || len(recs) != 6 {
		t.Fatalf("%d %v", len(recs), err)
	}
	runs := Runs(recs, func(pid int, st uint64) bool { return pid == 12 && st == 3 })
	got := []string{}
	for _, r := range runs {
		got = append(got, r.Start.ID+":"+r.State)
	}
	if strings.Join(got, " ") != "a-4:finished a-3:running a-2:outcome-unknown a-1:failed" {
		t.Fatal(got)
	}
	d := LastDryRuns(runs, "srv-b")["emergency"]
	if d.ID != "a-4" || d.Exit != 0 {
		t.Fatalf("newest dry run wins: %+v", d)
	}
}

// Every mix of "does something answer" and "what does the BMC say" gives the expected verdict.
func TestJudge(t *testing.T) {
	for _, c := range []struct {
		checks []string
		bmc    string
		want   string
	}{
		{[]string{"silent", "silent"}, "off", VerdictConfirmedOff},
		{[]string{"silent", "answers"}, "off", VerdictConflict},
		{[]string{"answers"}, "on", VerdictAnswers},
		{[]string{"silent"}, "unknown", VerdictUnknown},
		{[]string{"silent"}, "on", VerdictUnknown},
	} {
		e := &Evidence{BMC: c.bmc}
		for _, r := range c.checks {
			e.Checks = append(e.Checks, Check{Name: "x", Result: r})
		}
		Judge(e)
		if e.Verdict != c.want || e.Explain == "" {
			t.Errorf("%v %s -> %s", c.checks, c.bmc, e.Verdict)
		}
	}
}

// --- More script checks ---

// The generic scripts load standby-lib.sh from their own folder: accepted. A look-alike that could load it from
// somewhere else (a variable, another command) is still refused.
func TestCheckScriptsSelfSource(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("ownership check needs root (the build container runs as root)")
	}
	d := t.TempDir()
	writeScripts(t, d)
	self := "#!/bin/bash\n. \"$(cd \"$(dirname \"$0\")\" && pwd)/standby-lib.sh\"\n"
	for _, n := range []string{"promote.sh", "demote.sh", "standby-verify.sh"} {
		os.WriteFile(filepath.Join(d, n), []byte(self), 0o755)
	}
	if _, err := CheckScripts(d); err != nil {
		t.Fatal("self-locating source refused:", err)
	}
	for _, bad := range []string{
		"#!/bin/bash\n. \"$LIBDIR/standby-lib.sh\"\n",
		"#!/bin/bash\n. \"$(cd \"$(dirname \"$1\")\" && pwd)/standby-lib.sh\"\n",
		"#!/bin/bash\n. \"$(cd /tmp && pwd)/standby-lib.sh\"\n",
	} {
		os.WriteFile(filepath.Join(d, "promote.sh"), []byte(bad), 0o755)
		if _, err := CheckScripts(d); err == nil || !strings.Contains(err.Error(), "another folder") {
			t.Fatalf("look-alike accepted: %q (%v)", bad, err)
		}
	}
}

// One scheduled script: anything another user could change is refused, a missing script has its own error.
func TestCheckScriptUnsafe(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("ownership check needs root (the build container runs as root)")
	}
	d := t.TempDir()
	writeScripts(t, d)
	if err := CheckScript(d, "replicate.sh"); err != nil {
		t.Fatal(err)
	}
	if err := CheckScript(d, "nothere.sh"); err != ErrNoScript {
		t.Fatal("missing script:", err)
	}
	p := filepath.Join(d, "replicate.sh")
	bad := func(what string, do, undo func()) {
		do()
		if err := CheckScript(d, "replicate.sh"); err == nil || err == ErrNoScript {
			t.Errorf("%s accepted (%v)", what, err)
		}
		undo()
	}
	bad("world-writable script", func() { os.Chmod(p, 0o777) }, func() { os.Chmod(p, 0o755) })
	bad("script of another user", func() { os.Chown(p, 99, 100) }, func() { os.Chown(p, 0, 0) })
	bad("writable library", func() { os.Chmod(filepath.Join(d, "standby-lib.sh"), 0o666) }, func() { os.Chmod(filepath.Join(d, "standby-lib.sh"), 0o644) })
	bad("writable folder", func() { os.Chmod(d, 0o777) }, func() { os.Chmod(d, 0o755) })
	os.Chmod(d, 0o777)
	if _, err := CheckScripts(d); err == nil {
		t.Error("CheckScripts accepted a writable folder")
	}
}

// --- Preview limits and settings hash ---

func TestPreparedPreviewsAreCappedAndLong(t *testing.T) {
	var n Nonces
	for i := 0; i < 500; i++ {
		if p := n.Put(Prepared{}, t0.Add(time.Duration(i)*time.Millisecond)); len(p.Nonce) != 34 {
			t.Fatal("nonce length", p.Nonce)
		}
	}
	if len(n.m) > maxPrepared {
		t.Fatalf("%d previews kept", len(n.m))
	}
}

func TestSettingsHashSeesAChange(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "dr.conf"), []byte("POOL=a"), 0o600)
	a := SettingsHash(d)
	os.WriteFile(filepath.Join(d, "dr.conf"), []byte("POOL=b"), 0o600)
	if a == "" || a == SettingsHash(d) {
		t.Fatal("a changed dr.conf goes unnoticed")
	}
}

// A power cut leaves half a line; the next record must not be glued to it.
func TestHistoryAfterAHalfLine(t *testing.T) {
	h := History{Path: filepath.Join(t.TempDir(), "actions.jsonl")}
	if err := h.Append(Record{ID: "a-1", Event: "started"}); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(h.Path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"id":"a-2","event":"star`)
	f.Close()
	for _, id := range []string{"a-3", "a-4"} {
		if err := h.Append(Record{ID: id, Event: "started"}); err != nil {
			t.Fatal(err)
		}
	}
	recs, err := h.All()
	if err != nil || len(recs) != 3 || recs[1].ID != "a-3" {
		t.Fatalf("records %+v (%v)", recs, err)
	}
	if b, _ := os.ReadFile(h.Path); strings.Contains(string(b), "\n\n") {
		t.Errorf("empty line written: %q", b)
	}
}
