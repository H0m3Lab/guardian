// conf_test.go: tests how the DR settings are read from dr.conf, and the fallback to standby-lib.sh.

package drobs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// confFixture is a dr.conf with a made-up secret that must not leave the parser.
const confFixture = `# Guardian DR settings
POOL="tank2"
FREQ_DS="appdata projects"   # every 15 min
SERVICE_IP="198.18.0.10"
LANIF=br0
SSHKEY="/root/.ssh/id_ed25519_standby"
APPS="proxy db web"
API_TOKEN="do-not-leak"
`

// Missing settings get the scripts' defaults; settings outside the allowlist never come out.
func TestLibFromConfDefaultsAndAllowlist(t *testing.T) {
	v, un := LibFromConf(confFixture, "/mnt/tank2/dr", "/boot/config/guardian")
	want := map[string]string{"POOL": "tank2", "FREQ_DS": "appdata projects", "NIGHT_DS": "", "SERVICE_IP": "198.18.0.10",
		"LANIF": "br0", "OUT": "/mnt/tank2/backups/standby", "STATE": "/mnt/tank2/backups/standby/state",
		"LOGDIR": "/mnt/tank2/backups/logs", "SB": "/mnt/tank2/dr", "HL": "/boot/config/guardian"}
	for k, w := range want {
		if v[k] != w {
			t.Errorf("%s = %q, want %q", k, v[k], w)
		}
	}
	if len(un) != 0 {
		t.Errorf("unparsed %v", un)
	}
	for k := range v { // only allowlisted names leave the parser (APPS, SSHKEY, API_TOKEN stay behind)
		if !contains(LibVars, k) && k != "PROJECTS" {
			t.Errorf("non-allowlisted %s leaked", k)
		}
	}
}

// The state folder is always OUT/state, even when dr.conf names another one.
func TestLibFromConfStateNotFromFile(t *testing.T) {
	v, _ := LibFromConf("POOL=p\nOUT=/mnt/p/x\nSTATE=/etc\n", "/s", "/h")
	if v["STATE"] != "/mnt/p/x/state" {
		t.Fatalf("STATE = %q", v["STATE"])
	}
}

func TestReadLibPrefersConfThenLib(t *testing.T) {
	root := t.TempDir()
	must := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	must("/s/standby-lib.sh", "POOL=oldpool\nFREQ_DS=\"a\"\n")
	v, _, src, err := ReadLib(root, "/s", "/h")
	if err != nil || src != "standby-lib.sh" || v["POOL"] != "oldpool" {
		t.Fatalf("lib fallback: %v %s %v", err, src, v)
	}
	must("/h/dr.conf", "POOL=\"newpool\"\nFREQ_DS=\"a\"\n")
	v, _, src, err = ReadLib(root, "/s", "/h")
	if err != nil || src != "dr.conf" || v["POOL"] != "newpool" {
		t.Fatalf("dr.conf first: %v %s %v", err, src, v)
	}
}

// A setting that is there but unreadable is reported. Before, its default was used and the observer looked in the wrong place.
func TestBadSettingIsNotTheDefault(t *testing.T) {
	v, un := LibFromConf("POOL=p\nFREQ_DS=\"a\"\nSERVICE_IP=198.18.0.10\nLANIF=br0\nOUT=$(x)\nLOGDIR=/a b\nNIGHT_DS=\"$x\"\n", "/s", "/h")
	if got := strings.Join(un, " "); got != "NIGHT_DS OUT STATE LOGDIR" {
		t.Errorf("not parsed: %q (values %v)", got, v)
	}
	if _, un := LibFromConf("POOL=p\nFREQ_DS=\"a\"\nSERVICE_IP=198.18.0.10\nLANIF=br0\nOUT=\"\"\n", "/s", "/h"); len(un) != 0 {
		t.Errorf("empty and missing settings have defaults: %v", un)
	}
}
