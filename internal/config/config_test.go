// config_test.go: tests settings (validation, defaults, older formats), credentials, saved versions and safe file
// writing.
// Works in temp folders. TestWriteStaysInsideShare also needs to write under /mnt and is skipped when it cannot.

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// canary is the fake password that must never be printed.
const canary = "CANARY-9f3b1c-not-a-real-secret"

// --- Credentials ---

func TestCredentialNeverPrinted(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bmc-a.cred"), []byte("host=203.0.113.5\nuser=reader\npassword="+canary+"\n"), 0o600)
	c, err := LoadCredential(dir, "bmc-a")
	if err != nil {
		t.Fatal(err)
	}
	if c.Password() != canary {
		t.Fatal("password not loaded")
	}
	b, _ := json.Marshal(c)
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v %+v %#v", c, c, c), string(b)} {
		if strings.Contains(s, canary) {
			t.Fatalf("credential leaked in %q", s)
		}
	}
}

func TestCredentialNameValidated(t *testing.T) {
	if _, err := LoadCredential(t.TempDir(), "../../etc/shadow"); err == nil {
		t.Fatal("path traversal accepted")
	}
	if err := WriteCredential(t.TempDir(), "../x", "u", "p"); err == nil {
		t.Fatal("path traversal accepted on write")
	}
}

func TestWriteCredentialRoundTripAndRejectsLineBreaks(t *testing.T) {
	dir := t.TempDir()
	if err := WriteCredential(dir, "bmc", "reader", "pw\nuser=root"); err == nil {
		t.Fatal("line break in password accepted (would inject a key)")
	}
	if err := WriteCredential(dir, "bmc", "reader", canary); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCredential(dir, "bmc")
	if err != nil || c.User != "reader" || c.Password() != canary {
		t.Fatalf("round trip: %v %v", c, err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "bmc.cred"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if set, _ := CredentialInfo(dir, "bmc"); !set {
		t.Fatal("info says not set")
	}
}

// --- Settings: what is refused, older formats, defaults ---

// Each line has one mistake.
func TestValidateRejectsBadConfig(t *testing.T) {
	bad := []string{
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"ssh"}]}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"redfish","url":"ftp://x"}]}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"ipmi-lan"}]}`,
		`{"schema":2,"this_server":"a; rm -rf /"}`,
		`{"schema":2,"this_server":"a","unknown_field":true}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"redfish","url":"http://bmc"}]}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"redfish","url":"https://bmc","tls_sha256":"zz"}]}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"redfish","url":"https://bmc\"><script>"}]}`,
		`{"schema":2,"this_server":"a","peers":[{"name":"b","addresses":[]}]}`,
		`{"schema":2,"this_server":"a","peers":[{"name":"a","addresses":["192.0.2.1"]}]}`,
		`{"schema":2,"this_server":"a","peers":[{"name":"b","addresses":["192.0.2.1; id"]}]}`,
		`{"schema":2,"this_server":"a","stackbrief":{"enabled":true}}`,
		`{"schema":2,"this_server":"a","stackbrief":{"enabled":true,"path":"/boot/config/x.json"}}`,
		`{"schema":2,"this_server":"a","stackbrief":{"enabled":true,"path":"/mnt/user/../../etc/passwd"}}`, // guard:allow (traversal fixture)
		`{"schema":2,"this_server":"a","backup":{"copy_to":"/boot/backups"}}`,
		`{"schema":3,"this_server":"a"}`,
		`{"schema":2,"this_server":"a","dr":{"scripts_dir":"relative/dir"}}`,
		`{"schema":2,"this_server":"a","dr":{"pair_peer":"b"}}`,
		`{"schema":2,"this_server":"a","peers":[{"name":"c","addresses":["192.0.2.3"]}],"dr":{"pair_peer":"b"}}`,
		`{"schema":2,"this_server":"a","dr":{"evidence_target":"nope"}}`,
	}
	for i, b := range bad {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("case %d accepted: %s", i, b)
		}
	}
}

// An old shared file becomes this server's own section: only what it polled itself.
func TestV1ConfigConvertsToThisServersSection(t *testing.T) {
	v1 := `{"schema":1,"this_server":"b","data_dir":"/mnt/p/ug","servers":[
	 {"name":"a","address":"192.0.2.1","targets":[{"id":"a-bmc","type":"redfish","url":"https://192.0.2.11","credential":"a-bmc","polled_by":["b"]},{"id":"a-host","type":"host","polled_by":["a"]}]},
	 {"name":"b","address":"192.0.2.2","targets":[{"id":"b-host","type":"host","polled_by":["b"]}]}],"stackbrief":{"enabled":false}}`
	c, err := Parse([]byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	if c.Schema != 2 || len(c.Targets) != 2 || c.Targets[0].Server != "a" || c.Targets[1].Server != "b" {
		t.Fatalf("conversion: %+v", c.Targets)
	}
	if len(c.Addresses) != 1 || c.Addresses[0] != "192.0.2.2" {
		t.Fatalf("addresses: %v", c.Addresses)
	}
	if c.Stackbrief.Enabled {
		t.Fatal("stackbrief must stay off")
	}
}

func TestDefaultsStackbriefOff(t *testing.T) {
	c, err := Parse([]byte(`{"schema":2,"this_server":"a"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Stackbrief.Enabled || c.Stackbrief.Path != "" || c.Backup.CopyTo != "" || c.Backup.KeepVersions != 20 {
		t.Fatalf("defaults: %+v %+v", c.Stackbrief, c.Backup)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	c, err := Load("../../plugin/config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Targets) == 0 {
		t.Fatal("example has no targets")
	}
}

// --- Versions and saving ---

// Only changes are saved, only the newest are kept, and a broken config.json falls back to the newest version.
func TestVersionsKeepNOnlyOnChangeAndFallback(t *testing.T) {
	dir := t.TempDir()
	v := Versions{Dir: filepath.Join(dir, "versions")}
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		b := []byte(fmt.Sprintf(`{"schema":2,"this_server":"a","stale_factor":%d}`, i+2))
		if _, err := v.Save(b, "edit", now.Add(time.Duration(i)*time.Second), 3, ""); err != nil {
			t.Fatal(err)
		}
	}
	if id, _ := v.Save([]byte(`{"schema":2,"this_server":"a","stale_factor":6}`), "edit", now.Add(time.Minute), 3, ""); id != "" {
		t.Fatal("unchanged content wrote a new version (flash wear)")
	}
	list, _ := v.List()
	if len(list) != 3 {
		t.Fatalf("kept %d versions, want 3", len(list))
	}
	for _, keep := range []int{4, 3, 2} { // N+1, N, N-1
		v.prune(keep)
	}
	if l, _ := v.List(); len(l) != 2 {
		t.Fatalf("prune: %d", len(l))
	}
	p := filepath.Join(dir, "config.json")
	os.WriteFile(p, []byte{}, 0o600) // zero bytes after a power cut
	c, from, err := LoadWithFallback(p, v)
	if err != nil || from == "" || c.StaleFactor != 6 {
		t.Fatalf("fallback: %v %q %v", c, from, err)
	}
	os.WriteFile(p, []byte(`{"schema":2,"this_ser`), 0o600) // truncated
	if _, from, err := LoadWithFallback(p, v); err != nil || from == "" {
		t.Fatalf("truncated fallback: %q %v", from, err)
	}
	if _, err := v.Read("../../etc/passwd"); err == nil {
		t.Fatal("version id traversal accepted")
	}
}

// Refused settings leave both config.json and the versions as they were.
func TestWriteConfigVersionsFirstAndRefusesInvalid(t *testing.T) {
	dir := t.TempDir()
	v := Versions{Dir: filepath.Join(dir, "versions")}
	p := filepath.Join(dir, "config.json")
	c, _ := Parse([]byte(`{"schema":2,"this_server":"a"}`))
	if _, err := WriteConfig(p, c, v, "edit", time.Now()); err != nil {
		t.Fatal(err)
	}
	c.ThisServer = "bad name"
	if _, err := WriteConfig(p, c, v, "edit", time.Now()); err == nil {
		t.Fatal("invalid config written")
	}
	got, err := Load(p)
	if err != nil || got.ThisServer != "a" {
		t.Fatalf("config changed by a refused write: %v %v", got, err)
	}
	if l, _ := v.List(); len(l) != 1 {
		t.Fatalf("versions: %d", len(l))
	}
}

// A link in the path, or as the file itself, is refused.
func TestOutputPathsRefuseSymlinks(t *testing.T) {
	dir := t.TempDir()
	os.Symlink("/etc", filepath.Join(dir, "link"))
	if err := WriteFileNoFollow(filepath.Join(dir, "link", "passwd"), []byte("x"), 0o644); err == nil {
		t.Fatal("wrote through a symlinked folder")
	}
	os.Symlink("/etc/hostname", filepath.Join(dir, "f.json"))
	if err := WriteFileNoFollow(filepath.Join(dir, "f.json"), []byte("x"), 0o644); err == nil {
		t.Fatal("wrote through a symlinked file")
	}
}

func TestFailedConfigWriteIsAnErrorNotACopyWarning(t *testing.T) {
	dir := t.TempDir()
	v := Versions{Dir: filepath.Join(dir, "versions")}
	p := filepath.Join(dir, "config.json")
	os.Mkdir(p, 0o700) // config.json cannot be replaced (a folder is in the way)
	c, _ := Parse([]byte(`{"schema":2,"this_server":"a"}`))
	_, err := WriteConfig(p, c, v, "edit", time.Now())
	if err == nil || errors.Is(err, ErrCopyFailed) {
		t.Fatalf("a failed config.json write must be a hard error, got %v", err)
	}
}

// --- DR settings and links ---

func TestDRPairPeerAccepted(t *testing.T) {
	ok := `{"schema":2,"this_server":"a","peers":[{"name":"b","addresses":["192.0.2.2"]}],"targets":[{"id":"b-bmc","server":"b","type":"ipmi-lan","host":"192.0.2.9","credential":"b-bmc"}],"dr":{"pair_peer":"b","evidence_target":"b-bmc"}}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
}

// The older key homelab_dir still works; dr_dir wins when both are there.
func TestDRDirReadsOlderKey(t *testing.T) {
	c, err := Parse([]byte(`{"schema":2,"this_server":"a","data_dir":"/mnt/tank/g","targets":[],"dr":{"enabled":false,"homelab_dir":"/boot/config/old"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.DR.DRDir != "/boot/config/old" || c.DR.HomelabDir != "" {
		t.Fatalf("dr_dir=%q homelab_dir=%q", c.DR.DRDir, c.DR.HomelabDir)
	}
	c, err = Parse([]byte(`{"schema":2,"this_server":"a","data_dir":"/mnt/tank/g","targets":[],"dr":{"enabled":false,"dr_dir":"/boot/config/new","homelab_dir":"/boot/config/old"}}`))
	if err != nil || c.DR.DRDir != "/boot/config/new" {
		t.Fatalf("dr_dir wins: %v %+v", err, c.DR)
	}
}

func TestValidWebURL(t *testing.T) {
	for _, u := range []string{"http://192.0.2.1", "https://tower.example:8443", "https://tower.example/sub"} {
		if !ValidWebURL(u) {
			t.Errorf("refused %s", u)
		}
	}
	for _, u := range []string{"javascript:alert(1)", "data:text/html,x", "https://", "https://u:p@192.0.2.1", "https://a b", "ftp://192.0.2.1", "//192.0.2.1", `https://a"x`} {
		if ValidWebURL(u) {
			t.Errorf("accepted %s", u)
		}
	}
}

// Shell characters, a script link, a login in a URL and a weak cipher are refused.
func TestValidateRejectsUnsafeValues(t *testing.T) {
	for i, b := range []string{
		`{"schema":2,"this_server":"a","dr":{"scripts_dir":"/mnt/p/x; id"}}`,
		`{"schema":2,"this_server":"a","dr":{"scripts_dir":"/mnt/p/$(id)"}}`,
		`{"schema":2,"this_server":"a","data_dir":"/etc/x"}`,
		`{"schema":2,"this_server":"a","web_url":"javascript:alert(1)"}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"redfish","url":"https://u:p@192.0.2.5"}]}`,
		`{"schema":2,"this_server":"a","targets":[{"id":"t","type":"ipmi-lan","host":"192.0.2.5","cipher":1}]}`,
	} {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("case %d accepted: %s", i, b)
		}
	}
}

// --- Writing inside a share, first start ---

// A folder that is swapped for a link after the NoSymlinks check must still not lead the write or delete outside.
func TestWriteStaysInsideShare(t *testing.T) {
	if err := os.MkdirAll("/mnt/ugtest/share", 0o755); err != nil {
		t.Skip("needs root for /mnt")
	}
	defer os.RemoveAll("/mnt/ugtest")
	out := t.TempDir()
	victim := filepath.Join(out, "f.json")
	os.WriteFile(victim, []byte("keep"), 0o600)
	os.Symlink(out, "/mnt/ugtest/share/d")
	if err := writeInside("/mnt/ugtest/share/d/f.json", []byte("x"), 0o600, true); err == nil {
		t.Error("write left the share")
	}
	if err := RemoveInside("/mnt/ugtest/share/d/f.json"); err == nil {
		t.Error("delete left the share")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("file outside changed: %q", b)
	}
	if err := writeInside("/mnt/ugtest/share/n/f.json", []byte("x"), 0o600, true); err != nil {
		t.Fatal(err)
	}
	if err := RemoveInside("/mnt/ugtest/share/n/f.json"); err != nil {
		t.Fatal(err)
	}
}

// A fresh install gets starting settings; a damaged file or saved versions are never replaced.
func TestFirstRun(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "guardian", "config.json")
	v := Versions{Dir: filepath.Join(d, "guardian", "versions")}
	if made, err := FirstRun(p, v, time.Now()); err != nil || !made {
		t.Fatalf("fresh install: %v %v", made, err)
	}
	c, err := Load(p)
	if err != nil || len(c.Targets) != 1 || c.Targets[0].Type != "host" || c.DR.Enabled || len(c.Peers) != 0 {
		t.Fatalf("starting settings: %v %+v", err, c)
	}
	os.WriteFile(p, []byte("{broken"), 0o600)
	if made, _ := FirstRun(p, v, time.Now()); made {
		t.Fatal("a damaged file was replaced")
	}
	os.Remove(p)
	if made, _ := FirstRun(p, v, time.Now()); made {
		t.Fatal("started over although saved versions exist")
	}
	if _, id, err := LoadWithFallback(p, v); err != nil || id == "" {
		t.Fatalf("missing file: saved version not used: %v", err)
	}
}

// A login saved on the page is used exactly as typed; blanks behind a line of a file made by hand still go.
func TestPasswordEndingInASpace(t *testing.T) {
	dir := t.TempDir()
	if err := WriteCredential(dir, "bmc", "reader", canary+" "); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadCredential(dir, "bmc"); err != nil || c.Password() != canary+" " {
		t.Errorf("saved with a space at the end, loaded without (%v)", err)
	}
	os.WriteFile(filepath.Join(dir, "hand.cred"), []byte("user=reader \r\n password="+canary+" \t\r\n"), 0o600)
	if c, err := LoadCredential(dir, "hand"); err != nil || c.User != "reader" || c.Password() != canary {
		t.Errorf("file made by hand: user %q (%v)", c.User, err)
	}
}
