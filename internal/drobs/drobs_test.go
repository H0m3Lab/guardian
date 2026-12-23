// drobs_test.go: tests the DR observer: reading settings, cron lines and the check log, collecting facts, and the
// replication verdicts.
// Uses a made-up server in temp folders and a fake command runner; no real zfs, zpool or docker is needed.

package drobs

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- Reading the scripts' settings, schedule and log ---

var t0 = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

// libFixture is a standby-lib.sh of an older script set, with its settings as plain assignments.
const libFixture = `#!/bin/bash
HL=/boot/config/guardian
ROLE_FILE=$HL/role                 # primary | standby | fenced
PEER=$(cat $HL/peer 2>/dev/null)   # the other server
SERVICE_IP=192.0.2.15            # the address every client uses
POOL=tank
FREQ_DS="appdata projects backups vms"   # every 15 min
NIGHT_DS="isos archives"                 # nightly
ALL_DS="$FREQ_DS $NIGHT_DS"
SB=/mnt/$POOL/projects/standby
OUT=/mnt/$POOL/backups/standby     # exported config
STATE=$OUT/state
LOGDIR=/mnt/$POOL/backups/logs
LANIF=br0
`

// Plain assignments are read; anything the shell would have to run is reported as not parsed.
func TestParseLibSimpleAssignmentsOnly(t *testing.T) {
	v, un := ParseLib(libFixture)
	want := map[string]string{"POOL": "tank", "FREQ_DS": "appdata projects backups vms", "NIGHT_DS": "isos archives",
		"SERVICE_IP": "192.0.2.15", "LANIF": "br0", "OUT": "/mnt/tank/backups/standby", "STATE": "/mnt/tank/backups/standby/state",
		"LOGDIR": "/mnt/tank/backups/logs", "SB": "/mnt/tank/projects/standby", "HL": "/boot/config/guardian"}
	for k, w := range want {
		if v[k] != w {
			t.Errorf("%s = %q, want %q", k, v[k], w)
		}
	}
	if len(un) != 0 {
		t.Errorf("unparsed: %v", un)
	}
	v, un = ParseLib("POOL=$(zpool list -H -o name | head -1)\nFREQ_DS=`echo a`\nOUT=/mnt/$UNKNOWN/x\nSTATE=/x; rm -rf /\n")
	for _, k := range []string{"POOL", "FREQ_DS", "OUT", "STATE"} {
		if _, ok := v[k]; ok || !contains(un, k) {
			t.Errorf("%s must be reported as not parsed, got %q (unparsed %v)", k, v[k], un)
		}
	}
}

// Next and previous run times, a date that never comes, and a field that is not a number.
func TestCronParseNextPrev(t *testing.T) {
	jobs := ParseCron(`# DR
*/15 * * * * /mnt/tank/projects/standby/replicate.sh frequent > /dev/null 2>&1 && /x/push.sh repl-frequent
45 1 * * * /mnt/tank/projects/standby/replicate.sh nightly > /dev/null 2>&1
5 * * * * /mnt/tank/projects/standby/sync-config.sh > /dev/null 2>&1
0 7 * * 1-5 /mnt/tank/projects/standby/standby-check.sh
0 7 31 2 * /never.sh
x 7 * * * /bad.sh
`)
	if len(jobs) != 6 {
		t.Fatalf("jobs: %d", len(jobs))
	}
	if jobs[0].Script != "replicate.sh" || jobs[0].Args != "frequent" || jobs[2].Args != "" {
		t.Fatalf("command parse: %+v %+v", jobs[0], jobs[2])
	}
	at := time.Date(2026, 11, 25, 12, 7, 30, 0, time.UTC) // a Wednesday
	if n := jobs[0].Next(at); !n.Equal(time.Date(2026, 11, 25, 12, 15, 0, 0, time.UTC)) {
		t.Errorf("*/15 next %v", n)
	}
	if n := jobs[0].Prev(at); !n.Equal(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("*/15 prev %v", n)
	}
	if n := jobs[1].Next(at); !n.Equal(time.Date(2026, 11, 26, 1, 45, 0, 0, time.UTC)) {
		t.Errorf("nightly next %v", n)
	}
	sat := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	if n := jobs[3].Next(sat); !n.Equal(time.Date(2026, 11, 30, 7, 0, 0, 0, time.UTC)) {
		t.Errorf("weekday next %v", n)
	}
	if !jobs[4].Next(at).IsZero() {
		t.Error("Feb 31 must never match (zero, not a guess)")
	}
	if jobs[5].Error == "" {
		t.Error("bad field accepted")
	}
}

// Only the last run in the log counts, and it is complete only with its closing line.
func TestParseCheckLogTakesLastRun(t *testing.T) {
	log := `2026-11-24 07:00:01 === standby-check on srv-a, role primary
2026-11-24 07:00:05 PROBLEM: peer only has a Trial license
2026-11-24 07:00:11 === 1 problem(s)
2026-11-25 07:00:01 === standby-check on srv-a, role primary
2026-11-25 07:00:02 ok: peer 198.51.100.2 is standby
2026-11-25 07:00:05 PROBLEM: peer only has a Trial license
2026-11-25 07:00:06 PROBLEM: appdata on peer is stale (3 h, repl-x)
2026-11-25 07:00:11 === 2 problem(s)
`
	r := ParseCheckLog(log, time.UTC)
	if r == nil || r.At.Day() != 25 || len(r.Problems) != 2 || r.OK != 1 || !r.Complete || r.Role != "primary" {
		t.Fatalf("%+v", r)
	}
	if r := ParseCheckLog(log[:strings.LastIndex(log, "2026-11-25 07:00:11")], time.UTC); r.Complete {
		t.Fatal("a run without its closing line must not count as complete")
	}
}

// every problem line standby-check.sh can print must map to an observer check (the gate compares them)
func TestEveryStandbyCheckProblemHasACheck(t *testing.T) {
	lines := []string{
		"peer 198.51.100.2 role 'unreachable'", "appdata on peer is stale (277777 h, none)",
		"vms on peer is not read-only (off)", "partial receive left on peer: tank/appdata",
		"peer pool: DEGRADED 40%", "Unraid version differs: here 7.4.0, peer 7.3.1",
		"plugins differ: < a.plg", "peer only has a Trial license", "peer GUI is on port 80 (NPM needs it)",
		"peer runs containers other than allowed (test-*): x", "peer services not in standby state: x",
		"boot-guard.sh differs or missing on peer", "peer go does not run boot-guard", "peer standby cron missing",
		"sync-config.sh has not succeeded for 5 h", "images not yet on peer: a.tar.zst",
		"replication failing-frequent: appdata send/recv", "role file missing or unknown (x)",
	}
	for _, l := range lines {
		if ProblemID(l) == "" {
			t.Errorf("no observer check for standby-check line %q", l)
		}
	}
}

// --- A made-up server ---

// fakeRunner answers allowed commands from fixtures and records every call.
type fakeRunner struct {
	calls []string
	out   map[string]string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if !Allowed(name, args) {
		return nil, ErrNotAllowed
	}
	for k, v := range f.out {
		if strings.HasPrefix(line, k) {
			return []byte(v), nil
		}
	}
	return nil, fmt.Errorf("no fixture for %q", line)
}

// writeTree creates files (path → content) under root.
func writeTree(t *testing.T, root string, files map[string]string) {
	for p, c := range files {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// standbyTree is the flash and pool of a healthy pair member with the given role.
func standbyTree(root string, t *testing.T, role string) {
	writeTree(t, root, map[string]string{
		"/boot/config/guardian/role":                     role + "\n",
		"/boot/config/guardian/peer":                     "198.51.100.1\n",
		"/boot/config/guardian/boot-guard.sh":            "#!/bin/bash\n",
		"/boot/config/go":                                "/boot/config/guardian/boot-guard.sh\n",
		"/boot/config/plugins/dynamix/dr.cron":           "*/15 * * * * /mnt/tank/projects/standby/replicate.sh frequent > /dev/null 2>&1\n5 * * * * /mnt/tank/projects/standby/sync-config.sh\n",
		"/boot/config/plugins/a.plg":                     "x",
		"/boot/config/Pro.key":                           "x",
		"/boot/config/ident.cfg":                         "PORT=\"8080\"\n",
		"/boot/config/docker.cfg":                        "DOCKER_ENABLED=\"no\"\n",
		"/boot/config/domain.cfg":                        "SERVICE=\"disable\"\n",
		"/etc/unraid-version":                            "version=\"7.4.0\"\n",
		"/var/local/emhttp/var.ini":                      "mdState=\"STARTED\"\n",
		"/mnt/tank/projects/standby/standby-lib.sh":      libFixture,
		"/mnt/tank/projects/standby/replicate.sh":        "#!/bin/bash\n",
		"/mnt/tank/backups/standby/state/appdata":        fmt.Sprintf("repl-1 %d\n", t0.Add(-10*time.Minute).Unix()),
		"/mnt/tank/backups/standby/state/sync-ok":        fmt.Sprintf("%d\n", t0.Add(-30*time.Minute).Unix()),
		"/mnt/tank/backups/standby/images/manifest.tsv":  "img:1\tsha\timg_1.tar.zst\n",
		"/mnt/tank/backups/standby/images/img_1.tar.zst": "data",
	})
}

// fixtureRunner answers the zfs and zpool calls: one replicated snapshot of the given age and GUID, and the read-only
// state.
func fixtureRunner(snapAge time.Duration, guid, ro string) *fakeRunner {
	return &fakeRunner{out: map[string]string{
		"zpool list -H -o health,capacity tank":                 "ONLINE\t40%\n",
		"zfs get -H -o name,value -r receive_resume_token tank": "tank\t-\ntank/appdata\t-\n",
		"zfs list -H -p -t snapshot":                            fmt.Sprintf("tank/x@auto-1\t1\t90\t1\ntank/x@repl-1\t%s\t100\t%d\n", guid, t0.Add(-snapAge).Unix()),
		"zfs get -H -o value readonly":                          ro + "\n",
	}}
}

// --- Collecting facts ---

// Collecting changes no file, runs only allowed commands, and leaves the pool alone while that is not allowed.
func TestCollectIsReadOnlyAndSkipsPoolWhenNotAllowed(t *testing.T) {
	root := t.TempDir()
	standbyTree(root, t, "standby")
	before := treeHash(t, root)
	r := fixtureRunner(10*time.Minute, "111", "on")
	s := Settings{Root: root, ScriptsDir: "/mnt/tank/projects/standby", DRDir: "/boot/config/guardian",
		CronFile: "/boot/config/plugins/dynamix/dr.cron", PoolAllowed: true}
	f := Collect(context.Background(), s, r, t0)
	if !f.PoolMounted || f.Role != "standby" || len(f.Datasets) != 6 || f.Datasets[0].Snaps[0].GUID != "111" {
		t.Fatalf("facts: %+v", f)
	}
	if f.State["appdata"].Snap != "repl-1" || f.SyncOK.IsZero() || f.ImagesTotal != 1 || len(f.ImagesMissing) != 0 {
		t.Fatalf("state: %+v %v %d %v", f.State, f.SyncOK, f.ImagesTotal, f.ImagesMissing)
	}
	for _, c := range r.calls {
		fs := strings.Fields(c)
		if !Allowed(fs[0], fs[1:]) {
			t.Errorf("observer ran a non-read command: %s", c)
		}
	}
	if treeHash(t, root) != before {
		t.Fatal("the observer changed a file")
	}
	r2 := fixtureRunner(0, "1", "on")
	s.PoolAllowed = false
	f = Collect(context.Background(), s, r2, t0)
	if f.PoolMounted || len(r2.calls) != 0 || len(f.Datasets) != 0 {
		t.Fatalf("pool touched while not allowed: %v", r2.calls)
	}
	if _, err := (ExecRunner{}).Run(context.Background(), "zfs", "destroy", "tank/x"); err != ErrNotAllowed {
		t.Fatal("ExecRunner allowed zfs destroy")
	}
	if _, err := (ExecRunner{}).Run(context.Background(), "bash", "-c", "id"); err != ErrNotAllowed {
		t.Fatal("ExecRunner allowed bash")
	}
}

// treeHash changes when any file under root changes (name, size, time or content).
func treeHash(t *testing.T, root string) string {
	var b strings.Builder
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			c, _ := os.ReadFile(p)
			fmt.Fprintf(&b, "%s %d %s %x\n", p, fi.Size(), fi.ModTime(), md5Hex(c))
		}
		return nil
	})
	return b.String()
}

// --- Verdicts ---

// pairFacts collects the facts of a healthy primary and standby that trust each other's DR key.
func pairFacts(t *testing.T, snapAge time.Duration, pGUID, sGUID, ro string) (*Facts, *Facts) {
	pr, sr := t.TempDir(), t.TempDir()
	standbyTree(pr, t, "primary")
	standbyTree(sr, t, "standby")
	s := Settings{ScriptsDir: "/mnt/tank/projects/standby", DRDir: "/boot/config/guardian", CronFile: "/boot/config/plugins/dynamix/dr.cron", PoolAllowed: true}
	s.Root = pr
	pf := Collect(context.Background(), s, fixtureRunner(snapAge, pGUID, "off"), t0)
	s.Root = sr
	sf := Collect(context.Background(), s, fixtureRunner(snapAge, sGUID, ro), t0)
	pf.StandbyKey, sf.StandbyKey = "SHA256:p", "SHA256:s"
	pf.AuthorizedKeys, sf.AuthorizedKeys = []string{"SHA256:s"}, []string{"SHA256:p"}
	return pf, sf
}

// checkState returns the state of one check, or "missing".
func checkState(v PairView, id string) string {
	for _, c := range v.Checks {
		if c.ID == id {
			return c.State
		}
	}
	return "missing"
}

// One healthy pair, then one thing wrong at a time.
func TestComparePairVerdicts(t *testing.T) {
	pf, sf := pairFacts(t, 10*time.Minute, "111", "111", "on")
	p := Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}
	s := Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}
	v := ComparePair(p, s, nil, t0)
	if v.State != "ok" {
		t.Fatalf("healthy pair not ok: %s %+v", v.Summary, v.Checks)
	}
	if v.Datasets[0].GUIDMatch != "yes" {
		t.Fatalf("guid: %+v", v.Datasets[0])
	}
	cases := []struct {
		name    string
		age     time.Duration
		pg, sg  string
		ro      string
		id, exp string
	}{
		{"just under 45 min", 44*time.Minute + 59*time.Second, "1", "1", "on", "fresh:appdata", "ok"},
		{"at 45 min", 45 * time.Minute, "1", "1", "on", "fresh:appdata", "ok"},
		{"over 45 min", 45*time.Minute + time.Second, "1", "1", "on", "fresh:appdata", "critical"},
		{"nightly fine at 25 h", 25 * time.Hour, "1", "1", "on", "fresh:isos", "ok"},
		{"nightly over 26 h", 26*time.Hour + time.Second, "1", "1", "on", "fresh:isos", "critical"},
		{"guid mismatch", time.Minute, "1", "2", "on", "guid:appdata", "critical"},
		{"standby writable", time.Minute, "1", "1", "off", "ro:appdata", "critical"},
	}
	for _, c := range cases {
		pf, sf := pairFacts(t, c.age, c.pg, c.sg, c.ro)
		v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0)
		if got := checkState(v, c.id); got != c.exp {
			t.Errorf("%s: %s = %s, want %s", c.name, c.id, got, c.exp)
		}
	}
	// standby clock 10 minutes ahead: the age is still 40 minutes, the snapshot was made with the primary's clock
	pf, sf = pairFacts(t, 40*time.Minute, "1", "1", "on")
	v = ComparePair(Member{Server: "a", Facts: pf, Reachable: true},
		Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0.Add(10 * time.Minute), FetchedAt: t0}, nil, t0)
	if got := checkState(v, "fresh:appdata"); got != "ok" {
		t.Errorf("skew: %s", got)
	}
	// unreachable standby: never ok, and the role check reports it like standby-check does
	v = ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: false}, nil, t0)
	if v.State != "critical" || checkState(v, "role") != "critical" {
		t.Fatalf("unreachable standby: %s", v.State)
	}
	// failing state file + missing sync-ok + overdue frequent job
	pf, sf = pairFacts(t, time.Minute, "1", "1", "on")
	pf.Failing["frequent"] = "appdata send/recv"
	pf.SyncOK = time.Time{}
	pf.State["appdata"] = StateEntry{Snap: "repl-0", At: t0.Add(-2 * time.Hour)}
	v = ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0)
	if checkState(v, "failing:frequent") != "critical" || checkState(v, "sync") != "warning" || checkState(v, "job:replicate frequent") != "warning" {
		t.Fatalf("checks: %+v", v.Checks)
	}
	// pool not mounted on the standby: critical, never ok and never old data shown as current
	pf, sf = pairFacts(t, time.Minute, "1", "1", "on")
	sf.PoolMounted, sf.Datasets = false, nil
	v = ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0)
	if checkState(v, "pool") != "critical" || checkState(v, "fresh:appdata") != "critical" || v.State == "ok" {
		t.Fatalf("pool not mounted: %s %+v", v.State, v.Checks)
	}
	// Docker on with only allowed containers
	pf, sf = pairFacts(t, time.Minute, "1", "1", "on")
	sf.DockerEnabled, sf.Containers = "yes", []string{"qa-1"}
	if checkState(ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, []string{"qa-*"}, t0), "services") != "ok" {
		t.Fatal("allowed container flagged")
	}
	sf.Containers = []string{"qa-1", "nginx"}
	if checkState(ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, []string{"qa-*"}, t0), "services") != "warning" {
		t.Fatal("other container not flagged")
	}
	// lost DR trust
	sf.AuthorizedKeys = nil
	if checkState(ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0), "trust:a") != "critical" {
		t.Fatal("lost DR key trust not flagged")
	}
}

// The observer and standby-check.sh agree only when both name the same problems.
// 0.5.1: a dataset only the primary replicates, parts that could not be read, and a primary that looked before the last run.
func TestDatasetOnlyOnThePrimaryIsShown(t *testing.T) {
	pf, sf := pairFacts(t, 10*time.Minute, "111", "111", "on")
	extra := pf.Datasets[0]
	extra.Name = "photos"
	pf.Datasets = append(pf.Datasets, extra)
	v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0},
		Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}, nil, t0)
	if checkState(v, "fresh:photos") != "critical" || v.State != "critical" || len(v.Datasets) != len(pf.Datasets) {
		t.Fatalf("a dataset without a copy is not shown: %s %+v", v.State, v.Datasets)
	}
}

func TestUnreadPartsAreNeverOK(t *testing.T) {
	for _, c := range []struct{ part, id string }{{unreadResume, "resume"}, {unreadContainers, "services"}, {unreadImages, "images"}} {
		pf, sf := pairFacts(t, 10*time.Minute, "111", "111", "on")
		sf.DockerEnabled, sf.VMService = "yes", "disable"
		sf.ResumeTokens, sf.Containers, sf.ImagesMissing, sf.ImagesTotal = []string{}, []string{}, []string{}, 0
		sf.Errors = []string{c.part + ": timed out"}
		v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0},
			Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}, nil, t0)
		if checkState(v, c.id) != "unknown" || v.State == "ok" {
			t.Errorf("%s not read, but %s is %q (%s)", c.part, c.id, checkState(v, c.id), v.State)
		}
	}
}

func TestSnapshotNewerThanThePrimarysListIsNoMismatch(t *testing.T) {
	pf, sf := pairFacts(t, 10*time.Minute, "111", "111", "on")
	d := &sf.Datasets[0]
	last := d.Snaps[len(d.Snaps)-1]
	last.Name, last.GUID, last.Creation = "repl-new", "999", t0
	d.Snaps = append(d.Snaps, last)
	see := func() string {
		v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0},
			Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}, nil, t0)
		return v.Datasets[0].GUIDMatch
	}
	if got := see(); got != "unknown" {
		t.Errorf("made after the primary looked: %q", got)
	}
	pf.ObservedAt = t0.Add(time.Minute)
	if got := see(); got != "no" {
		t.Errorf("the primary looked later and does not have it: %q", got)
	}
}

func TestAgreementWithStandbyCheck(t *testing.T) {
	pf, sf := pairFacts(t, time.Minute, "1", "1", "on")
	sf.LicenseReal = false
	pf.LastCheck = &CheckResult{At: t0, Complete: true, Problems: []string{"peer only has a Trial license"}}
	v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0)
	if v.Agreement == nil || !v.Agreement.Agree {
		t.Fatalf("agreement: %+v", v.Agreement)
	}
	pf.LastCheck.Problems = append(pf.LastCheck.Problems, "appdata on peer is stale (3 h, repl-1)")
	v = ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0)
	if v.Agreement.Agree {
		t.Fatal("disagreement not detected")
	}
}

// Credentials never reach peers or the UI. Only the allowlisted variables leave ParseLib, and
// lines it cannot parse are reported by variable NAME only, never by content.
func TestLibSecretsNeverLeaveTheServer(t *testing.T) {
	const secret = "sekret-token-0001" // guard:allow (test fixture)
	lib := libFixture + "PUSH_TOKEN=\"" + secret + "\"\nSMTP_PASS=" + secret + "\nPOOL=$(echo " + secret + ")\n"
	v, un := ParseLib(lib)
	b, _ := json.Marshal(map[string]any{"lib": v, "unparsed": un})
	if strings.Contains(string(b), secret) || strings.Contains(string(b), "PUSH_TOKEN") {
		t.Fatalf("lib output carries a non-allowlisted value: %s", b)
	}
	root := t.TempDir()
	standbyTree(root, t, "standby")
	os.WriteFile(filepath.Join(root, "/mnt/tank/projects/standby/standby-lib.sh"), []byte(lib), 0o644)
	f := Collect(context.Background(), Settings{Root: root, ScriptsDir: "/mnt/tank/projects/standby", DRDir: "/boot/config/guardian",
		CronFile: "/boot/config/plugins/dynamix/dr.cron", PoolAllowed: true}, fixtureRunner(time.Minute, "1", "on"), t0)
	fb, _ := json.Marshal(f)
	if strings.Contains(string(fb), secret) {
		t.Fatal("DR facts carry a secret from standby-lib.sh")
	}
}

// --- When the comparison is skipped ---

func TestAgreementOnlyRightAfterAStandbyCheckRun(t *testing.T) {
	pf, sf := pairFacts(t, time.Minute, "1", "1", "on")
	pf.LastCheck = &CheckResult{At: t0.Add(-2 * time.Hour), Complete: true, Problems: []string{"peer only has a Trial license"}}
	v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Facts: sf, Reachable: true}, nil, t0)
	if v.Agreement != nil {
		t.Fatal("a 2-hour-old standby-check run must not be compared with the current state")
	}
	// a member that is reachable but has not sent DR facts yet is "unknown", not "not reachable"
	v = ComparePair(Member{Server: "a", Facts: pf, Reachable: true}, Member{Server: "b", Reachable: true}, nil, t0)
	if checkState(v, "sfacts") != "unknown" || checkState(v, "role") != "missing" {
		t.Fatalf("no-facts standby: %+v", v.Checks)
	}
}

// --- 0.5.2 ---

// Both servers' clocks differ. The age of a snapshot is measured with the clock that made it: the primary's.
func TestSnapshotAgeUsesThePrimarysClock(t *testing.T) {
	for _, c := range []struct {
		name string
		skew time.Duration // the standby's clock minus the primary's
		age  time.Duration // the real age of the snapshot
		want string
	}{
		{"standby 40 min ahead, fresh copy", 40 * time.Minute, 10 * time.Minute, "ok"},
		{"standby 2 min behind, just made", -2 * time.Minute, time.Minute, "ok"},
		{"standby 2 h behind, old copy", -2 * time.Hour, 90 * time.Minute, "critical"},
		{"clocks equal, a second in the future", 0, -time.Second, "ok"},
		{"clock was changed: dated in 3 hours", 0, -3 * time.Hour, "warning"},
	} {
		pf, sf := pairFacts(t, c.age, "111", "111", "on")
		sf.ObservedAt = t0.Add(c.skew)
		v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0},
			Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0.Add(c.skew), FetchedAt: t0}, nil, t0)
		if got := checkState(v, "fresh:appdata"); got != c.want || v.Datasets[0].State != c.want {
			t.Errorf("%s: %s, want %s (age %d s)", c.name, got, c.want, v.Datasets[0].AgeS)
		}
		if a := checkState(v, "arrive:appdata"); c.want == "ok" && a != "missing" {
			t.Errorf("%s: arriving check says %s", c.name, a)
		}
	}
}

func TestNoGUIPortIsNotOK(t *testing.T) {
	for port, want := range map[string]string{"8080": "ok", "80": "warning", "": "warning"} {
		pf, sf := pairFacts(t, 10*time.Minute, "111", "111", "on")
		sf.GUIPort = port
		v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0},
			Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}, nil, t0)
		if got := checkState(v, "port"); got != want {
			t.Errorf("port %q: %s, want %s", port, got, want)
		}
	}
}

func TestUnreadSettingIsShown(t *testing.T) {
	pf, sf := pairFacts(t, 10*time.Minute, "111", "111", "on")
	pf.LibUnparsed = []string{"NIGHT_DS"}
	v := ComparePair(Member{Server: "a", Facts: pf, Reachable: true, GeneratedAt: t0, FetchedAt: t0},
		Member{Server: "b", Facts: sf, Reachable: true, GeneratedAt: t0, FetchedAt: t0}, nil, t0)
	if checkState(v, "settings:a") != "warning" || v.State == "ok" {
		t.Errorf("nightly datasets are not looked at, and nothing says so: %s", v.Summary)
	}
}
