// compare.go: turns the DR facts of both servers into the replication view: checks, dataset and job rows, one
// verdict, and how well it agrees with the last standby-check.sh run.
// Called by cluster.Build. Reads no files, uses no network, runs nothing. Untrusted: the other server's Facts (names
// and texts in them are cleaned by cluster.DecodeReport before they get here).

package drobs

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// --- What the view is made of ---

// Member is one pair member's facts as seen from the instance that builds the view.
type Member struct {
	Server      string    `json:"server"`
	Facts       *Facts    `json:"-"`
	Reachable   bool      `json:"reachable"`    // facts are current (own facts, or a peer reached on its last pull)
	GeneratedAt time.Time `json:"generated_at"` // the member's own clock when the facts were sent
	FetchedAt   time.Time `json:"fetched_at"`   // our clock when we received them
}

// clock is "now" on the member's clock, so times the member wrote down itself keep their right age when the clocks
// differ. A received snapshot keeps the primary's creation time, so its age is taken with the primary's clock.
func (m Member) clock(now time.Time) time.Time {
	if m.GeneratedAt.IsZero() || m.FetchedAt.IsZero() {
		return now
	}
	return m.GeneratedAt.Add(now.Sub(m.FetchedAt))
}

// Check is one line of the view. Checks that standby-check.sh makes too (SC) use its wording for problems.
type Check struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"` // ok | warning | critical | unknown
	Detail string `json:"detail"`
	SC     bool   `json:"standby_check"` // the same check exists in standby-check.sh (gate comparison)
}

// DatasetRow is one replicated dataset: the newest snapshot on each side, its age and the verdict.
type DatasetRow struct {
	Name          string    `json:"name"`
	Set           string    `json:"set"`
	PrimaryLatest string    `json:"primary_latest,omitempty"`
	StandbyLatest string    `json:"standby_latest,omitempty"`
	StandbyAt     time.Time `json:"standby_at,omitempty"`
	AgeS          int64     `json:"age_s"`
	LimitS        int64     `json:"limit_s"`
	GUIDMatch     string    `json:"guid_match"` // yes | no | unknown
	ReadOnly      string    `json:"standby_readonly,omitempty"`
	LastRepl      time.Time `json:"last_replication,omitempty"` // primary state file
	State         string    `json:"state"`
}

// JobRow is one line of the primary's DR schedule with its last success.
type JobRow struct {
	Name     string    `json:"name"`
	Spec     string    `json:"spec"`
	LastOK   time.Time `json:"last_ok,omitempty"`
	Next     time.Time `json:"next_scheduled,omitempty"`
	Overdue  bool      `json:"overdue"`
	LimitS   int64     `json:"limit_s"`
	State    string    `json:"state"`
	Detail   string    `json:"detail,omitempty"`
	RunsOn   string    `json:"runs_on"`
	Schedule string    `json:"schedule_on_both"` // same | differs | unknown
}

// Agreement compares the observer with the last real standby-check run (M2 gate evidence).
type Agreement struct {
	CheckAt          time.Time `json:"check_at"`
	CheckProblems    []string  `json:"check_problems"`
	ObserverProblems []string  `json:"observer_problems"`
	Agree            bool      `json:"agree"`
	Unmatched        []string  `json:"unmatched,omitempty"` // standby-check lines the observer has no check for
}

// PairView is the whole replication view of one pair.
type PairView struct {
	Primary   string       `json:"primary"`
	Standby   string       `json:"standby"`
	State     string       `json:"state"`
	Summary   string       `json:"summary"`
	Checks    []Check      `json:"checks"`
	Datasets  []DatasetRow `json:"datasets"`
	Jobs      []JobRow     `json:"jobs"`
	LastCheck *CheckResult `json:"last_check,omitempty"`
	Agreement *Agreement   `json:"agreement,omitempty"`
	Members   []Member     `json:"members"`
}

// clockSlack is how far in the future a snapshot may seem to be before the clocks are doubted.
const clockSlack = 5 * time.Minute

// AgreementWindow: how long after a standby-check run the observer is compared with it (M2 gate).
const AgreementWindow = 30 * time.Minute

// stateRank: "unknown" is worse than "ok", so a view with something unread is never plain ok.
var stateRank = map[string]int{"ok": 0, "unknown": 1, "warning": 2, "critical": 3}

func worst(a, b string) string {
	if stateRank[b] > stateRank[a] {
		return b
	}
	return a
}

// --- The comparison ---

// ComparePair builds the replication view. allowContainers are name globs the admin allows on the standby.
// Limits and problem texts follow standby-check.sh: 45 minutes for frequent datasets, 26 hours for nightly ones.
// Proven: drobs_test.go TestComparePairVerdicts.
func ComparePair(p, s Member, allowContainers []string, now time.Time) PairView {
	v := PairView{Primary: p.Server, Standby: s.Server, State: "ok", Members: []Member{p, s}, Checks: []Check{},
		Datasets: []DatasetRow{}, Jobs: []JobRow{}}
	add := func(id, name, state, detail string, sc bool) {
		v.Checks = append(v.Checks, Check{ID: id, Name: name, State: state, Detail: detail, SC: sc})
	}
	pf, sf := p.Facts, s.Facts
	// --- Both servers: reachable, facts present, right role ---
	// An unreachable server is critical; one without facts is unknown. Proven (standby): drobs_test.go
	// TestComparePairVerdicts, TestAgreementOnlyRightAfterAStandbyCheckRun.
	switch {
	case !p.Reachable:
		add("primary", "Primary reachable", "critical", p.Server+" is not reachable from here; its last report is shown", false)
	case pf == nil:
		add("primary", "Primary DR facts", "unknown", p.Server+" has not sent DR facts yet (observer off there, or just started)", false)
	}
	if pf != nil {
		v.LastCheck = pf.LastCheck
		if pf.Role != "primary" {
			add("ownrole", "Primary role", "critical", fmt.Sprintf("%s role is %q", p.Server, pf.Role), true)
		}
	}
	switch {
	case !s.Reachable:
		add("role", "Standby role", "critical", fmt.Sprintf("standby %s not reachable (standby-check: peer role 'unreachable')", s.Server), true)
	case sf == nil:
		add("sfacts", "Standby DR facts", "unknown", s.Server+" has not sent DR facts yet (observer off there, or just started)", false)
	default:
		if sf.Role == "standby" {
			add("role", "Standby role", "ok", s.Server+" is standby", true)
		} else {
			add("role", "Standby role", "critical", fmt.Sprintf("peer role '%s'", sf.Role), true)
		}
	}
	if pf != nil && pf.PoolMounted == false {
		add("ppool", "Primary pool", "unknown", p.Server+": pool not mounted (array stopped) — replication facts not read", false)
	}
	if sf != nil && s.Reachable && !sf.PoolMounted {
		add("pool", "Standby pool health", "critical", "peer pool: not mounted (array stopped?)", true)
	}

	// --- Settings the observer could not read: the parts of this view that need them are missing ---
	// Proven: drobs_test.go TestUnreadSettingIsShown.
	for _, m := range []Member{p, s} {
		if m.Facts != nil && m.Reachable && m.Facts.PoolMounted && len(m.Facts.LibUnparsed) > 0 {
			add("settings:"+m.Server, "DR settings "+m.Server, "warning", m.Server+": DR settings not understood: "+strings.Join(m.Facts.LibUnparsed, " "), false)
		}
	}

	// --- Datasets: age, common snapshot and read-only on the standby ---
	// Every dataset either server replicates: one that is set up on the primary only has no copy, and must show.
	// Proven: drobs_test.go TestDatasetOnlyOnThePrimaryIsShown.
	// The snapshots were made on the primary and keep its time, also on the standby. Without a report from the primary the
	// standby's clock has to do. Proven: drobs_test.go TestSnapshotAgeUsesThePrimarysClock.
	snapClock := s.clock(now)
	if pf != nil {
		snapClock = p.clock(now)
	}
	pds := map[string]Dataset{}
	if pf != nil {
		for _, d := range pf.Datasets {
			pds[d.Name] = d
		}
	}
	var names []Dataset
	listed := map[string]bool{}
	for _, f := range []*Facts{sf, pf} {
		if f == nil {
			continue
		}
		for _, d := range f.Datasets {
			if !listed[d.Name] {
				listed[d.Name] = true
				names = append(names, d)
			}
		}
	}
	for _, d := range names {
		row := DatasetRow{Name: d.Name, Set: d.Set, GUIDMatch: "unknown", State: "unknown"}
		row.LimitS = int64((45 * time.Minute).Seconds())
		if d.Set == "nightly" {
			row.LimitS = int64((26 * time.Hour).Seconds())
		}
		var sd *Dataset
		if sf != nil {
			for i := range sf.Datasets {
				if sf.Datasets[i].Name == d.Name {
					sd = &sf.Datasets[i]
				}
			}
		}
		if pd, ok := pds[d.Name]; ok && len(pd.Snaps) > 0 {
			row.PrimaryLatest = pd.Snaps[len(pd.Snaps)-1].Name
		}
		if pf != nil {
			if st, ok := pf.State[d.Name]; ok {
				row.LastRepl = st.At
			}
		}
		if sf != nil && s.Reachable {
			var snaps []Snap
			var future time.Duration
			ro := ""
			if sd != nil && sf.PoolMounted {
				snaps, ro = sd.Snaps, sd.ReadOnly
			}
			row.ReadOnly = ro
			if len(snaps) > 0 {
				last := snaps[len(snaps)-1]
				row.StandbyLatest, row.StandbyAt = last.Name, last.Creation
				row.AgeS = int64(snapClock.Sub(last.Creation).Seconds())
				// The two clocks are never exactly equal: a little "in the future" is just new. Much more means a clock was
				// changed, and then nobody can say how old it is.
				if row.AgeS < 0 {
					future = time.Duration(-row.AgeS) * time.Second
					row.AgeS = 0
				}
				// Can the next replication continue from here? The standby's newest snapshot must be among the
				// primary's reported snapshots (the last 12) with the same GUID; the same name alone could be another
				// snapshot. Proven (other GUID): drobs_test.go TestComparePairVerdicts.
				// A snapshot made after the primary last looked cannot be in its list yet: not known, not a mismatch.
				// (Both times are the primary's clock: a snapshot keeps its creation time.)
				newer := pf != nil && !last.Creation.Before(pf.ObservedAt.Truncate(time.Second))
				if pd, ok := pds[d.Name]; ok && p.Reachable && !newer {
					row.GUIDMatch = "no"
					for _, ps := range pd.Snaps {
						if ps.Name == last.Name {
							if ps.GUID == last.GUID {
								row.GUIDMatch = "yes"
							}
							break
						}
					}
					if row.GUIDMatch == "no" {
						add("guid:"+d.Name, "Common snapshot "+d.Name, "critical",
							fmt.Sprintf("%s@%s on %s does not match the primary (next replication cannot continue from it)", d.Name, last.Name, s.Server), false)
					}
				}
			} else {
				row.AgeS = -1
			}
			// No snapshot (age below 0) is stale, never fresh. Proven: drobs_test.go TestComparePairVerdicts.
			lim := time.Duration(row.LimitS) * time.Second
			if future > clockSlack {
				row.State = "warning"
				add("fresh:"+d.Name, "Replicated "+d.Name, "warning", fmt.Sprintf("%s: the newest snapshot is dated %d min in the future, so its age is not known - check the clock of both servers",
					d.Name, int(future.Minutes())), false)
			} else if row.AgeS >= 0 && time.Duration(row.AgeS)*time.Second <= lim {
				row.State = "ok"
				add("fresh:"+d.Name, "Replicated "+d.Name, "ok", fmt.Sprintf("%s on peer is %d min old", d.Name, row.AgeS/60), true)
			} else {
				row.State = "critical"
				// 277777 h and "none" are what standby-check.sh prints when there is no snapshot.
				h := row.AgeS / 3600
				name := row.StandbyLatest
				if row.AgeS < 0 {
					h, name = 277777, "none"
				}
				add("fresh:"+d.Name, "Replicated "+d.Name, "critical", fmt.Sprintf("%s on peer is stale (%d h, %s)", d.Name, h, name), true)
			}
			// A standby that can be written to may drift from the primary. Proven: drobs_test.go
			// TestComparePairVerdicts.
			if ro != "on" {
				row.State = "critical"
				add("ro:"+d.Name, "Read-only "+d.Name, "critical", fmt.Sprintf("%s on peer is not read-only (%s)", d.Name, ro), true)
			}
			if row.GUIDMatch == "no" {
				row.State = "critical"
			}
		}
		v.Datasets = append(v.Datasets, row)
	}

	// --- Standby pool: half-finished receive, health ---
	if sf != nil && s.Reachable && sf.PoolMounted {
		if sf.unread(unreadResume) {
			add("resume", "No partial receive", "unknown", "could not be read on the standby", false)
		} else if len(sf.ResumeTokens) == 0 {
			add("resume", "No partial receive", "ok", "no partial receive on the standby", true)
		} else {
			add("resume", "No partial receive", "critical", "partial receive left on peer: "+strings.Join(sf.ResumeTokens, " "), true)
		}
		if strings.HasPrefix(sf.PoolHealth, "ONLINE") {
			add("pool", "Standby pool health", "ok", "peer pool "+sf.PoolHealth+" "+sf.PoolCapacity, true)
		} else {
			add("pool", "Standby pool health", "critical", "peer pool: "+sf.PoolHealth+" "+sf.PoolCapacity, true)
		}
	}
	// --- Same setup: could the standby really take over? ---
	// eq: equal and not empty is ok, so two values that could not be read are a warning, not "the same" (untested).
	if pf != nil && sf != nil && s.Reachable {
		eq := func(id, name string, a, b string, ok, bad string) {
			if a == b && a != "" {
				add(id, name, "ok", ok, true)
			} else {
				add(id, name, "warning", bad, true)
			}
		}
		eq("version", "Same Unraid version", pf.UnraidVersion, sf.UnraidVersion, "same Unraid version "+pf.UnraidVersion,
			fmt.Sprintf("Unraid version differs: here %s, peer %s", pf.UnraidVersion, sf.UnraidVersion))
		eq("plugins", "Same plugins", strings.Join(pf.Plugins, " "), strings.Join(sf.Plugins, " "), "same plugins",
			"plugins differ: "+listDiff(pf.Plugins, sf.Plugins))
		if sf.LicenseReal {
			add("license", "Standby license", "ok", "peer has a real license", true)
		} else {
			add("license", "Standby license", "warning", "peer only has a Trial license", true)
		}
		// no PORT line means Unraid's default, 80. Proven: drobs_test.go TestNoGUIPortIsNotOK
		switch sf.GUIPort {
		case "80":
			add("port", "Standby GUI port", "warning", "peer GUI is on port 80", true)
		case "":
			add("port", "Standby GUI port", "warning", "peer GUI is on port 80, or its port could not be read", true)
		default:
			add("port", "Standby GUI port", "ok", "peer GUI port "+sf.GUIPort, true)
		}
		// The standby must not run the real apps: they start only through promote.sh. Docker may run there for the
		// containers the admin allows. Proven: drobs_test.go TestComparePairVerdicts.
		switch {
		case sf.DockerEnabled == "no" && sf.VMService == "disable":
			add("services", "Standby services off", "ok", "peer Docker/VMs off", true)
		case sf.DockerEnabled == "yes" && sf.VMService == "disable" && sf.unread(unreadContainers):
			add("services", "Standby services off", "unknown", "peer Docker is on, but its containers could not be listed", false)
		case sf.DockerEnabled == "yes" && sf.VMService == "disable":
			var other []string
			for _, c := range sf.Containers {
				if !globAny(allowContainers, c) {
					other = append(other, c)
				}
			}
			if len(other) == 0 {
				add("services", "Standby services off", "ok", "peer Docker on for allowed containers only, VMs off", true)
			} else {
				add("services", "Standby services off", "warning", "peer runs containers other than the allowed ones: "+strings.Join(other, " "), true)
			}
		default:
			add("services", "Standby services off", "warning", fmt.Sprintf("peer services not in standby state: DOCKER_ENABLED=%s SERVICE=%s", sf.DockerEnabled, sf.VMService), true)
		}
		eq("bootguard", "Same boot-guard", pf.BootGuardMD5, sf.BootGuardMD5, "boot-guard.sh same", "boot-guard.sh differs or missing on peer")
		if sf.GoRunsBootGuard {
			add("go", "Standby runs boot-guard", "ok", "peer go runs boot-guard", true)
		} else {
			add("go", "Standby runs boot-guard", "warning", "peer go does not run boot-guard", true)
		}
		if sf.CronPresent {
			add("cron", "Standby has the DR schedule", "ok", "peer has standby cron", true)
		} else {
			add("cron", "Standby has the DR schedule", "warning", "peer standby cron missing", true)
		}
		if sf.PoolMounted {
			if sf.unread(unreadImages) {
				add("images", "Images on standby", "unknown", "no image list on the peer yet", false)
			} else if len(sf.ImagesMissing) == 0 {
				add("images", "Images on standby", "ok", fmt.Sprintf("all %d images on peer", sf.ImagesTotal), true)
			} else {
				add("images", "Images on standby", "warning", "images not yet on peer: "+strings.Join(sf.ImagesMissing, " "), true)
			}
		}
		// observer extras (not in standby-check)
		if pf.LibMD5 != "" && sf.LibMD5 != "" {
			if pf.LibMD5 == sf.LibMD5 && mapEq(pf.Scripts, sf.Scripts) {
				add("scripts", "Same DR scripts", "ok", "DR scripts identical on both", false)
			} else {
				add("scripts", "Same DR scripts", "warning", "DR scripts differ between "+p.Server+" and "+s.Server+": "+mapDiff(pf.Scripts, sf.Scripts), false)
			}
		}
		if pf.CronMD5 != "" && sf.CronMD5 != "" && pf.CronMD5 != sf.CronMD5 {
			add("cronsame", "Same DR schedule", "warning", "the DR schedule file differs between the pair members", false)
		}
		// Replication and promote log in with these keys. This compares fingerprints only; it does not try a login.
		// Proven (key no longer accepted): drobs_test.go TestComparePairVerdicts.
		trust := func(from, to *Facts, a, b string) {
			if from.StandbyKey == "" {
				add("trust:"+a, "DR SSH trust "+a+" → "+b, "unknown", a+": DR key not found", false)
			} else if containsStr(to.AuthorizedKeys, from.StandbyKey) {
				add("trust:"+a, "DR SSH trust "+a+" → "+b, "ok", b+" accepts "+a+"'s DR key", false)
			} else {
				add("trust:"+a, "DR SSH trust "+a+" → "+b, "critical", b+" no longer accepts "+a+"'s DR key", false)
			}
		}
		trust(pf, sf, p.Server, s.Server)
		trust(sf, pf, s.Server, p.Server)
	}
	// --- Primary: config export, failing replication, overdue jobs. Proven: drobs_test.go TestComparePairVerdicts ---
	if pf != nil && p.Reachable && pf.PoolMounted {
		pClock := p.clock(now)
		if !pf.SyncOK.IsZero() && pClock.Sub(pf.SyncOK) <= 2*time.Hour {
			add("sync", "Config/image export", "ok", "config/image export fresh", true)
		} else {
			h := int64(pClock.Sub(pf.SyncOK).Hours())
			if pf.SyncOK.IsZero() {
				h = int64(pClock.Sub(time.Unix(0, 0)).Hours())
			}
			add("sync", "Config/image export", "warning", fmt.Sprintf("sync-config.sh has not succeeded for %d h", h), true)
		}
		var sets []string
		for k := range pf.Failing {
			sets = append(sets, k)
		}
		sort.Strings(sets)
		for _, k := range sets {
			add("failing:"+k, "Replication "+k, "critical", fmt.Sprintf("replication failing-%s: %s", k, pf.Failing[k]), true)
		}
		v.Jobs = jobs(pf, sf, pClock)
		for _, j := range v.Jobs {
			if j.Overdue {
				add("job:"+j.Name, "Job "+j.Name, "warning", j.Detail, false)
			}
		}
	}
	if sf != nil && s.Reachable && sf.PoolMounted {
		// the standby's own standby-check verdict: has replication stopped arriving?
		for _, d := range sf.Datasets {
			lim := time.Hour
			if d.Set == "nightly" {
				lim = 26 * time.Hour
			}
			if len(d.Snaps) == 0 || snapClock.Sub(d.Snaps[len(d.Snaps)-1].Creation) > lim {
				add("arrive:"+d.Name, "Arriving "+d.Name, "critical", d.Name+": nothing received for over "+lim.String()+" - is the primary down?", false)
			}
		}
	}
	// --- Verdict: the worst state wins, the first problem is the summary ---
	var bad []string
	for _, c := range v.Checks {
		v.State = worst(v.State, c.State)
		if c.State == "critical" || c.State == "warning" {
			bad = append(bad, c.Detail)
		}
	}
	var unknown []string
	for _, c := range v.Checks {
		if c.State == "unknown" {
			unknown = append(unknown, c.Detail)
		}
	}
	switch len(bad) {
	case 0:
		v.Summary = "Replication healthy"
		if len(unknown) > 0 { // never "healthy" while something could not be read
			v.Summary = "Not fully known: " + unknown[0]
		}
	case 1:
		v.Summary = bad[0]
	default:
		v.Summary = fmt.Sprintf("%s (+%d more)", bad[0], len(bad)-1)
	}
	// the comparison only means something right after a real standby-check run (same state on both sides)
	if v.LastCheck != nil && p.Reachable && p.clock(now).Sub(v.LastCheck.At) >= 0 && p.clock(now).Sub(v.LastCheck.At) <= AgreementWindow {
		v.Agreement = agreement(v)
	}
	return v
}

// jobs makes one row per line of the primary's DR schedule. A job is overdue when its last success is older than its
// limit, or when there is none.
func jobs(pf, sf *Facts, now time.Time) []JobRow {
	var out []JobRow
	sameSchedule := "unknown"
	if sf != nil && pf.CronMD5 != "" && sf.CronMD5 != "" {
		sameSchedule = "differs"
		if pf.CronMD5 == sf.CronMD5 {
			sameSchedule = "same"
		}
	}
	// A dataset without a state file is left out here; its own age check above still finds it.
	latest := func(set string) time.Time {
		var t time.Time
		for _, d := range pf.Datasets {
			if d.Set == set {
				if st, ok := pf.State[d.Name]; ok && (t.IsZero() || st.At.Before(t)) {
					t = st.At // the OLDEST dataset of the set decides: every dataset must be current
				}
			}
		}
		return t
	}
	for _, j := range pf.Jobs {
		row := JobRow{Name: strings.TrimSpace(strings.TrimSuffix(j.Script, ".sh") + " " + j.Args), Spec: j.Spec, Next: j.Next,
			RunsOn: "primary", State: "ok", Schedule: sameSchedule}
		var lim time.Duration
		switch {
		case j.Script == "replicate.sh" && j.Args == "frequent":
			row.LastOK, lim = latest("frequent"), 45*time.Minute
		case j.Script == "replicate.sh" && j.Args == "nightly":
			row.LastOK, lim = latest("nightly"), 26*time.Hour
		case j.Script == "sync-config.sh":
			row.LastOK, lim = pf.SyncOK, 2*time.Hour
		case j.Script == "standby-check.sh":
			row.RunsOn = "both"
			if pf.LastCheck != nil {
				row.LastOK = pf.LastCheck.At
			}
			lim = 26 * time.Hour
		default:
			row.State, row.Detail = "unknown", "not a known DR job"
		}
		if j.Error != "" {
			row.State, row.Detail = "warning", "schedule not understood: "+j.Error
		}
		row.LimitS = int64(lim.Seconds())
		if lim > 0 && (row.LastOK.IsZero() || now.Sub(row.LastOK) > lim) {
			row.Overdue, row.State = true, "warning"
			if row.LastOK.IsZero() {
				row.Detail = row.Name + ": no successful run recorded"
			} else {
				row.Detail = fmt.Sprintf("%s: last success %s ago (limit %s)", row.Name, now.Sub(row.LastOK).Round(time.Minute), lim)
			}
		}
		out = append(out, row)
	}
	return out
}

// --- Agreement with standby-check.sh ---

// scPatterns: standby-check.sh problem lines → observer check ids. They match the script's exact wording, so a
// message changed there has to change here. Proven (every problem line has a check): drobs_test.go
// TestEveryStandbyCheckProblemHasACheck.
var scPatterns = []struct {
	re *regexp.Regexp
	id string // $1 is appended when present
}{
	{regexp.MustCompile(`^peer \S+ role `), "role"},
	{regexp.MustCompile(`^(\S+) on peer is stale`), "fresh:"},
	{regexp.MustCompile(`^(\S+) on peer is not read-only`), "ro:"},
	{regexp.MustCompile(`^partial receive left on peer`), "resume"},
	{regexp.MustCompile(`^peer pool:`), "pool"},
	{regexp.MustCompile(`^Unraid version differs`), "version"},
	{regexp.MustCompile(`^plugins differ`), "plugins"},
	{regexp.MustCompile(`^peer only has a Trial license`), "license"},
	{regexp.MustCompile(`^peer GUI is on port 80`), "port"},
	{regexp.MustCompile(`^peer (runs containers|services not in standby state)`), "services"},
	{regexp.MustCompile(`^boot-guard\.sh differs or missing on peer$`), "bootguard"},
	{regexp.MustCompile(`^peer go does not run boot-guard`), "go"},
	{regexp.MustCompile(`^peer standby cron missing`), "cron"},
	{regexp.MustCompile(`^sync-config\.sh has not succeeded`), "sync"},
	{regexp.MustCompile(`^images not yet on peer`), "images"},
	{regexp.MustCompile(`^replication failing-(\S+):`), "failing:"},
	{regexp.MustCompile(`^role file missing`), "ownrole"},
}

// ProblemID maps one standby-check problem line to the observer's check id ("" when unknown).
func ProblemID(line string) string {
	for _, p := range scPatterns {
		if m := p.re.FindStringSubmatch(line); m != nil {
			if strings.HasSuffix(p.id, ":") && len(m) > 1 {
				return p.id + m[1]
			}
			return p.id
		}
	}
	return ""
}

// agreement compares the problems of the last standby-check run with the observer's own, for the checks both make.
// nil when that run has no closing line in the log. Proven: drobs_test.go TestAgreementWithStandbyCheck.
func agreement(v PairView) *Agreement {
	if v.LastCheck == nil || !v.LastCheck.Complete {
		return nil
	}
	a := &Agreement{CheckAt: v.LastCheck.At, CheckProblems: []string{}, ObserverProblems: []string{}}
	want := map[string]bool{}
	for _, l := range v.LastCheck.Problems {
		id := ProblemID(l)
		if id == "" {
			a.Unmatched = append(a.Unmatched, l)
			continue
		}
		want[id] = true
		a.CheckProblems = append(a.CheckProblems, id)
	}
	got := map[string]bool{}
	for _, c := range v.Checks {
		if c.SC && (c.State == "warning" || c.State == "critical") {
			got[c.ID] = true
			a.ObserverProblems = append(a.ObserverProblems, c.ID)
		}
	}
	sort.Strings(a.CheckProblems)
	sort.Strings(a.ObserverProblems)
	a.Agree = len(a.Unmatched) == 0 && len(want) == len(got)
	for k := range want {
		if !got[k] {
			a.Agree = false
		}
	}
	return a
}

// --- Small helpers ---

// globAny reports whether name matches one of the patterns (a broken pattern matches nothing).
func globAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// listDiff shows what is only in a ("<") and only in b (">"), like diff does.
func listDiff(a, b []string) string {
	var out []string
	for _, x := range a {
		if !containsStr(b, x) {
			out = append(out, "< "+x)
		}
	}
	for _, x := range b {
		if !containsStr(a, x) {
			out = append(out, "> "+x)
		}
	}
	return strings.Join(out, " ")
}

func mapEq(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// mapDiff names the scripts that differ. When none do, it is the library's own hash that differs.
func mapDiff(a, b map[string]string) string {
	var out []string
	for k, v := range a {
		if b[k] != v {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return "standby-lib.sh"
	}
	return strings.Join(out, " ")
}
