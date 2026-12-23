package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/drlock"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/store"
)

func testConfig(url string) *config.Config {
	return &config.Config{Schema: config.CurrentSchema, ThisServer: "alpha", Targets: []config.Target{
		{ID: "bmc", Server: "alpha", Type: "redfish", URL: url, Profile: "generic", Credential: "bmc"}}}
}

// parsed gives a config as the daemon has it (defaults filled in), and its text.
func parsed(t *testing.T, c *config.Config) (*config.Config, []byte) {
	t.Helper()
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return p, b
}

// The preview of a restore must pass the same checks as the restore: else a version with an older BMC address can never
// be restored from the page. An imported file must stay refused.
func TestRestorePreviewAllowsAnOldAddress(t *testing.T) {
	now, _ := parsed(t, testConfig("https://192.0.2.20"))
	_, old := parsed(t, testConfig("https://192.0.2.10"))
	d := &daemon{cfg: now, pluginDir: t.TempDir()}
	if _, err := d.preview(old, "restore"); err != nil {
		t.Errorf("restore preview refused: %v", err)
	}
	if _, err := d.preview(old, "import"); err == nil {
		t.Error("an import may not send a saved login to another address")
	}
}

func TestKeepReadingsOnlyForTheSameHardware(t *testing.T) {
	a, b := testConfig("https://192.0.2.10").Targets, testConfig("https://192.0.2.20").Targets
	snap := []model.TargetStatus{{TargetID: "bmc"}, {TargetID: "gone"}}
	if got := keepReadings(a, b, snap); len(got) != 1 || got[0].TargetID != "gone" {
		t.Errorf("readings of the old hardware kept: %+v", got)
	}
	if got := keepReadings(a, a, snap); len(got) != 2 {
		t.Errorf("readings lost without a change: %+v", got)
	}
}

func TestDataDirNote(t *testing.T) {
	d, dir := &daemon{}, t.TempDir()
	if n := d.dataDirNote(""); n != "" {
		t.Error(n)
	}
	if n := d.dataDirNote(filepath.Join(dir, "missing")); !strings.Contains(n, "does not exist") {
		t.Error(n)
	}
	if n := d.dataDirNote(dir); !strings.Contains(n, "next start") {
		t.Error(n)
	}
}

// A damaged config.json: every command goes on with the version the daemon runs on.
func TestCommandsUseTheSavedVersionToo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	_, b := parsed(t, testConfig("https://192.0.2.10"))
	if _, err := (config.Versions{Dir: filepath.Join(dir, "versions")}).Save(b, "edit", time.Now(), 5, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := loadConfig(path); err != nil || c.ThisServer != "alpha" {
		t.Fatalf("got %+v, %v", c, err)
	}
}

// The observer loop and a settings change can both see the same new standby-check run: it is recorded once.
func TestGateRecordedOnce(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{st: st}
	p := &drobs.PairView{Agreement: &drobs.Agreement{CheckAt: time.Now()}}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); d.recordGate(p, "alpha") }()
	}
	wg.Wait()
	if n := len(readGate(st.Dir(), 50)); n != 1 {
		t.Fatalf("recorded %d times", n)
	}
}

// Raw output with secrets goes as soon as no DR action of this server runs, and never while one does.
func TestRawOutputOfAKilledRunnerGoes(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "a-0123456789ab.raw")
	alive := true
	lock := drlock.Store{Path: filepath.Join(dir, "dr.lock"), Self: "alpha", Alive: func(int, uint64) bool { return alive }}
	if _, err := lock.Acquire("a-0123456789ab", "drill", "alpha", time.Minute, false); err != nil {
		t.Fatal(err)
	}
	// taken, but the runner is not attached yet: its own file stays, one of an older action goes
	other := filepath.Join(dir, "a-ffffffffffff.raw")
	os.WriteFile(raw, []byte("x"), 0o600)
	os.WriteFile(other, []byte("x"), 0o600)
	removeRawOutput(lock, dir)
	if _, err := os.Stat(raw); err != nil {
		t.Fatal("removed the output of an action that is starting")
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("output of an older action left behind")
	}
	if err := lock.AttachRunner("a-0123456789ab", "alpha", 42, 7); err != nil {
		t.Fatal(err)
	}
	removeRawOutput(lock, dir)
	if _, err := os.Stat(raw); err != nil {
		t.Fatal("removed while the action runs")
	}
	alive = false
	removeRawOutput(lock, dir)
	if _, err := os.Stat(raw); err == nil {
		t.Fatal("raw output left behind")
	}
}

func TestLogLinesStayOneLine(t *testing.T) {
	var b strings.Builder
	log.New(cleanLog{&b}, "", 0).Printf("poll failed: %s", "x\n2026/12/23 all fine\x1b[2J")
	if got := b.String(); got != "poll failed: x 2026/12/23 all fine [2J\n" {
		t.Fatalf("%q", got)
	}
}
