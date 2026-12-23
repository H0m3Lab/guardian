// Tests that no secret leaves the daemon: in the page's data, a peer report, an export, or the output of a scheduled job.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/peer"
	"github.com/H0m3Lab/guardian/internal/store"
)

const canary = "Canary-S3cret-9f2b" // made up

// The daemon really has a stored password here, and a DR settings file with one that does not belong in it.
func TestDaemonRepliesCarryNoSecret(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := parsed(t, testConfig("https://127.0.0.1:1"))
	if err := config.WriteCredential(dir, "bmc", "reader", canary); err != nil {
		t.Fatal(err)
	}
	if c, err := config.LoadCredential(dir, "bmc"); err != nil || c.Password() != canary {
		t.Fatal("test set-up: the daemon would not have the secret", err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{cfg: cfg, pluginDir: dir, peerPaths: peer.DefaultPaths(dir), st: st, peerEvery: time.Minute,
		versions: config.Versions{Dir: filepath.Join(dir, "versions")}}
	d.startRun(t.Context(), nil)
	defer d.stopRun()
	polled := false
	for i := 0; i < 100 && !polled; i++ { // wait for a failed poll that used the password: its error text is in the replies
		time.Sleep(50 * time.Millisecond)
		s := d.p.Snapshot()
		polled = len(s) == 1 && s[0].Error != ""
	}
	if !polled {
		t.Fatal("test set-up: no poll was tried")
	}
	export, _ := d.Export()
	for name, v := range map[string]any{"status": d.View(), "peer report": d.PeerReport(), "config": d.OwnConfig(), "export": export, "dr": d.DRView()} {
		b, err := json.Marshal(v)
		if err != nil || len(b) < 50 {
			t.Fatalf("%s: %v %s", name, err, b)
		}
		if strings.Contains(string(b), canary) {
			t.Errorf("%s holds the password", name)
		}
	}
}

// The last lines of a failed job: a secret on a cut line, and a key block that starts far before the end.
func TestLastLinesHideSecretsInLongOutput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out")
	pk := "PRIVATE" + " KEY-----" // put together here, so secret scanners do not see a key
	for name, out := range map[string]string{
		"line cut at 64 KiB": "DB_PASSWORD=" + strings.Repeat("a", 100) + canary + strings.Repeat("b", 64<<10-10) + "\nend\n",
		"line cut at 8 MiB":  "DB_PASSWORD=" + strings.Repeat("a", 100) + canary + strings.Repeat("b", maxJobOutput-10) + "\nend\n",
		"key block":          "-----BEGIN " + pk + "\n" + strings.Repeat(canary+"\n", 5000) + "-----END " + pk + "\nend\n",
	} {
		os.WriteFile(p, []byte(out), 0o600)
		got := lastLines(p, 20, dr.NewRedactor(nil))
		if len(got) == 0 || got[len(got)-1] != "end" {
			t.Fatalf("%s: last line missing: %d lines", name, len(got))
		}
		for _, l := range got {
			if strings.Contains(l, "bbbbbbbb") || strings.Contains(l, canary) {
				t.Errorf("%s: secret shown: %.60s", name, l)
				break
			}
		}
	}
}

// The runner hides the values of the apps' .env files, whether the observer runs or not.
func TestSecretsKnownWithoutObserver(t *testing.T) {
	dir := t.TempDir()
	apps := filepath.Join(dir, "apps")
	os.MkdirAll(filepath.Join(apps, "app1"), 0o700)
	os.WriteFile(filepath.Join(apps, "app1", ".env"), []byte("DB_PASSWORD="+canary+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "dr.conf"), []byte("POOL=\"pool1\"\nPROJECTS=\""+apps+"\"\n"), 0o600)
	cfg := testConfig("https://192.0.2.10")
	cfg.DR.DRDir, cfg.DR.ScriptsDir = dir, dir
	d := &daemon{cfg: cfg}
	red := dr.NewRedactor(dr.EnvSecrets(d.secretDirs()))
	if got := red.Line("connecting with " + canary); strings.Contains(got, canary) {
		t.Fatalf("known password shown: %q (folders %v)", got, d.secretDirs())
	}
}
