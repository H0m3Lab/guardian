// DR actions, daemon side: collect fresh facts, let the rules decide (internal/dr), show a preview, and after the typed
// confirmation take the lock and start the detached runner (drrun.go). Also the DR page's data.
//
// Called by the page through internal/api. Reads the DR scripts, the role file, the history and the pair member (SSH);
// runs ping, arping and one `zfs list`. Writes the lock and a run spec in RAM. Untrusted input: the request bodies.
// Nothing here ever starts an action without a request from the page.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/H0m3Lab/guardian/internal/api"
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drlock"
	"github.com/H0m3Lab/guardian/internal/drobs"
)

// --- What the runner is told, and the only command lines that exist ---

// RunSpec is what the daemon hands the detached runner (root-only file in RAM). The runner rebuilds the command from
// the enum request + its options, never from a stored command line.
type RunSpec struct {
	ID         string            `json:"id"`
	Server     string            `json:"server"`
	Request    dr.Request        `json:"request"`
	NoSync     bool              `json:"no_sync"`
	PeerLock   bool              `json:"peer_lock"`
	Hashes     map[string]string `json:"hashes"`
	Verdict    string            `json:"verdict,omitempty"`
	Evidence   *dr.Evidence      `json:"evidence,omitempty"`
	Notes      []string          `json:"notes,omitempty"`
	SecretDirs []string          `json:"secret_dirs"`
}

// Argv builds the script and its arguments from the enum request (the only way a command line is made).
// Stops any other script or option from ever being run, whatever is in the request or the spec file.
// Proven: drrun_test.go TestArgvOnlyFromEnum.
func Argv(r dr.Request, noSync bool) (string, []string, error) {
	switch r.Action {
	case dr.Drill:
		return "standby-verify.sh", nil, nil
	case dr.DryRun:
		if r.Mode == "planned" || r.Mode == "emergency" {
			return "promote.sh", []string{"--" + r.Mode, "--dry-run"}, nil
		}
	case dr.Promote:
		switch {
		case r.Mode == "planned" && !r.Force:
			return "promote.sh", []string{"--planned"}, nil
		case r.Mode == "emergency" && r.Force:
			return "promote.sh", []string{"--emergency", "--force"}, nil
		case r.Mode == "emergency":
			return "promote.sh", []string{"--emergency"}, nil
		}
	case dr.Demote:
		if noSync {
			return "demote.sh", []string{"--no-final-sync"}, nil
		}
		return "demote.sh", nil, nil
	}
	return "", nil, errors.New("not a valid action")
}

// --- Facts: what the rules look at ---

// gather builds the facts for the rules, fresh (peer, evidence, lock); used at prepare AND again at start.
// Returns the facts, the evidence (promote and its dry run only) and the peer addresses that failed.
func (d *daemon) gather(ctx context.Context, r dr.Request) (dr.Facts, *dr.Evidence, []string) {
	cfg := d.config()
	self := localMemberFacts(cfg)
	f := dr.Facts{This: cfg.ThisServer, PairPeer: cfg.DR.PairPeer, Role: self.Role, ScriptsProblem: self.ScriptsProblem,
		Hashes: self.Hashes, Now: time.Now()}
	var tried []string
	// an unreachable peer is a fact, not an error: the rules decide which actions still work without it
	if cfg.DR.PairPeer != "" {
		pm, t, err := peerMemberFacts(ctx, cfg, d.peerPaths)
		tried = t
		if err == nil {
			f.PeerReachable, f.PeerRole, f.PeerHashes = true, pm.Role, pm.Hashes
		}
	}
	// a lock file that cannot be opened counts as held, never as free (untested). One with damaged content counts as free:
	// see drlock.Store read.
	if l, st, err := drLock(cfg).Current(); err == nil && l != nil {
		f.LockState, f.LockHolder = st, fmt.Sprintf("%s: %s (%s) since %s", l.Holder, l.Action, l.ID, l.Acquired.Local().Format("15:04"))
	} else if err != nil {
		f.LockState, f.LockHolder = "held", "lock file not readable: "+err.Error()
	}
	recs, _ := drHistory(d.pluginDir).All()
	f.LastDry = dr.LastDryRuns(dr.Runs(recs, drlock.ProcAlive), cfg.ThisServer)
	d.mu.RLock()
	facts := d.dr
	d.mu.RUnlock()
	// newest replicated snapshot the observer knows of: shown when a demote would leave changes behind
	if facts != nil {
		for _, s := range facts.State {
			if s.At.After(f.LastReplicated) {
				f.LastReplicated = s.At
			}
		}
	}
	var ev *dr.Evidence
	if r.Action == dr.Promote || r.Action == dr.DryRun {
		ev = d.evidence(ctx, f.PeerReachable, f.PeerRole)
		f.Verdict = ev.Verdict
	}
	return f, ev, tried
}

// Addresses and the interface name come from the DR settings. Only these shapes reach ping and arping, so a value that
// starts with "-" can never be read as an option. (untested)
var ipRE = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
var ifRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

// --- Evidence: is the other server really off? ---

// evidence gathers what is known about the other pair member (shown before a promote; the scripts decide).
func (d *daemon) evidence(ctx context.Context, peerAnswers bool, peerRole string) *dr.Evidence {
	cfg := d.config()
	d.mu.RLock()
	facts, p := d.dr, d.p
	d.mu.RUnlock()
	e := &dr.Evidence{At: time.Now().UTC(), BMC: "unknown", Checks: []dr.Check{}}
	ug := dr.Check{Name: "Guardian link to " + cfg.DR.PairPeer, Result: "silent"}
	if peerAnswers {
		ug.Result, ug.Detail = "answers", "reports role "+peerRole
	}
	e.Checks = append(e.Checks, ug)
	// silence proves nothing by itself (ping may be blocked); it only counts together with the BMC reading
	ping := func(name, ip string) {
		if !ipRE.MatchString(ip) {
			e.Checks = append(e.Checks, dr.Check{Name: name, Result: "unknown", Detail: "address not known"})
			return
		}
		c, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		res := "silent"
		if helper(c, "ping", "-c", "2", "-W", "1", ip).Run() == nil {
			res = "answers"
		}
		e.Checks = append(e.Checks, dr.Check{Name: name + " " + ip, Result: res})
	}
	var lib map[string]string
	peerAddr := ""
	if facts != nil {
		lib, peerAddr = facts.Lib, facts.PeerAddress
	}
	ping("Direct link ping", peerAddr)
	svc := lib["SERVICE_IP"]
	ping("Service IP ping", svc)
	// arping -D asks "does anyone use this address?": exit 0 = nobody answered, 1 = somebody did, anything else = unknown
	if lanif := lib["LANIF"]; ipRE.MatchString(svc) && ifRE.MatchString(lanif) {
		c, cancel := context.WithTimeout(ctx, 8*time.Second)
		err := helper(c, "arping", "-D", "-q", "-c", "3", "-w", "4", "-I", lanif, svc).Run()
		cancel()
		res := "unknown"
		var ee *exec.ExitError
		switch {
		case err == nil:
			res = "silent"
		case errors.As(err, &ee) && ee.ExitCode() == 1:
			res = "answers"
		}
		e.Checks = append(e.Checks, dr.Check{Name: "Service IP ARP " + svc, Result: res, Detail: arpText[res]})
	}
	// the BMC reading comes from this server's own poller, and only a recent one counts
	if id := cfg.DR.EvidenceTarget; id != "" && p != nil {
		for _, t := range p.Snapshot() {
			if t.TargetID != id || t.PowerOn == nil {
				continue
			}
			if !*t.PowerOn && !provenBMC(cfg, id) { // anyone on the network could fake "off" and invite a split brain
				e.BMCAge = "says off, but its certificate is not pinned (Settings: TLS pin), so this does not count"
				continue
			}
			age := time.Since(t.LastSuccess)
			e.BMCAge = agoText(age)
			if age < 2*cfg.Interval("sensors") {
				e.BMC = map[bool]string{true: "on", false: "off"}[*t.PowerOn]
			}
		}
	}
	dr.Judge(e)
	return e
}

// arpText explains the result of the ARP check in plain words.
var arpText = map[string]string{
	"answers": "someone else holds the address",
	"silent":  "nobody else holds the address",
	"unknown": "could not be checked (arping failed)",
}

// --- Helper commands ---

// helper is a short read-only command with the fixed environment; when ctx ends it is asked to stop, then killed.
func helper(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir, c.Env = "/", childEnv
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = 2 * time.Second
	return c
}

// provenBMC: the reading surely comes from that BMC. Redfish needs the pinned certificate; IPMI 2.0 proves both sides
// with the password. Proven: evidence_test.go.
// Stops somebody on the network from faking "power off" and so talking the admin into a second primary.
func provenBMC(cfg *config.Config, id string) bool {
	for _, t := range cfg.Targets {
		if t.ID == id {
			return t.Type != "redfish" || t.TLSSHA256 != "" && strings.HasPrefix(t.URL, "https://")
		}
	}
	return false
}

// agoText is an age in plain words for the page.
func agoText(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	return fmt.Sprintf("%d min ago", int(d.Minutes()))
}

// --- Page: DR status, warnings and output ---

// DRView is the Disaster Recovery page: role, the newest 30 actions, warnings, lock and schedule.
func (d *daemon) DRView() any {
	cfg := d.config()
	recs, _ := drHistory(d.pluginDir).All()
	runs := dr.Runs(recs, drlock.ProcAlive)
	if len(runs) > 30 {
		runs = runs[:30]
	}
	for i := range runs { // the page list does not need every field
		runs[i].Start.Evidence = nil
	}
	view := map[string]any{"server": cfg.ThisServer, "pair_peer": cfg.DR.PairPeer, "role": readRole(cfg), "runs": runs,
		"warnings": d.drWarnings(cfg, runs), "evidence_target": cfg.DR.EvidenceTarget,
		"schedule": scheduleState(cfg, d.pluginDir, d.cfgPath)}
	if l, st, err := drLock(cfg).Current(); err == nil && l != nil {
		view["lock"] = map[string]any{"lease": l, "state": st}
	}
	return view
}

// drWarnings: leftovers of an interrupted drill, long drills, and a scripts folder that somebody else could replace.
// It only tells; it cleans nothing up.
func (d *daemon) drWarnings(cfg *config.Config, runs []dr.Run) []string {
	w := []string{}
	if cfg.DR.Enabled && !d.ramMode { // RAM mode: the array is stopping, leave the pool alone
		if up := dr.LooseParent(cfg.DR.ScriptsDir); up != "" {
			w = append(w, "Users other than root can change "+up+", so they could put another folder in the place of the DR scripts, which run as root. "+
				"Give the scripts folder its own ZFS dataset directly on the pool, and do not share it (DR setup guide, section 5, step 1).")
		}
	}
	for _, r := range runs {
		if r.State == "running" && r.Start.Request.Action == dr.Drill && time.Since(r.Start.At) > 90*time.Minute {
			w = append(w, "The drill has run for more than 90 minutes. Its clones keep replication from pruning snapshots after about 2 hours.")
		}
		if r.State == "outcome-unknown" {
			w = append(w, fmt.Sprintf("%s %s started %s ended without a result (runner stopped, e.g. a reboot): check its output and the server's state.", r.Start.Request.Action, r.Start.ID, r.Start.At.Local().Format("2006-01-02 15:04")))
		}
	}
	d.mu.RLock()
	facts := d.dr
	d.mu.RUnlock()
	if facts != nil && facts.Role == "standby" {
		running := false
		for _, r := range runs {
			running = running || (r.State == "running" && r.Start.Request.Action == dr.Drill)
		}
		if !running && len(facts.Containers) > 0 {
			w = append(w, "Docker is running containers on the standby (a drill that was cut off leaves Docker on).")
		}
		if pool := facts.Lib["POOL"]; !running && drobs.ValidPool(pool) {
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if helper(c, "zfs", "list", "-H", "-o", "name", pool+"/verify").Run() == nil {
				w = append(w, pool+"/verify exists: left by a drill that was cut off (the next drill removes it), or your own dataset (then the drill refuses to run).")
			}
			cancel()
		}
	}
	return w
}

// runIDRE is the exact shape dr.NewID("a") makes. The id becomes part of file names, so nothing else gets through.
var runIDRE = regexp.MustCompile(`^a-[0-9a-f]{12}$`)

// DRLog returns the last lines of one action's output; the id is looked up in the history, never used blindly.
// Blocks path tricks: the id must have the exact shape AND be in the history. (untested)
// The RAM copy is complete and comes first; the shortened flash copy is what is left after a reboot.
func (d *daemon) DRLog(id string) (any, error) {
	if !runIDRE.MatchString(id) {
		return nil, api.Userf("bad id")
	}
	recs, err := drHistory(d.pluginDir).All()
	if err != nil {
		return nil, err
	}
	found := false
	for _, r := range recs {
		found = found || r.ID == id
	}
	if !found {
		return nil, api.Userf("no such action")
	}
	for _, p := range []string{filepath.Join(drRAMLogDir, id+".log"), filepath.Join(d.pluginDir, "actions", id+".log")} {
		if b, err := os.ReadFile(p); err == nil {
			lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
			if len(lines) > 400 {
				lines = lines[len(lines)-400:]
			}
			return map[string]any{"id": id, "lines": lines}, nil
		}
	}
	return map[string]any{"id": id, "lines": []string{"(output no longer available; see the summary in the history)"}}, nil
}

// --- Prepare: the preview and its one-time ticket ---

// prepareReq is the page's choice: fixed words only, never a command.
type prepareReq struct {
	Action string `json:"action"`
	Mode   string `json:"mode"`
	Force  bool   `json:"force"`
}

// drPrepare starts no DR script, it only runs read-only checks on both servers. It returns the decision and, when the action is allowed, a nonce that is good for one start
// within two minutes.
func (d *daemon) drPrepare(body []byte) (any, error) {
	var pr prepareReq
	if err := strictJSON(body, &pr); err != nil {
		return nil, err
	}
	r := dr.Request{Action: pr.Action, Mode: pr.Mode, Force: pr.Force}
	ctx, cancel := context.WithTimeout(d.ctx, time.Minute)
	defer cancel()
	f, ev, tried := d.gather(ctx, r)
	dec := dr.Decide(r, f)
	out := map[string]any{"decision": dec, "evidence": ev, "peer_reachable": f.PeerReachable, "peer_role": f.PeerRole,
		"peer_tried": tried, "last_replicated": f.LastReplicated, "lock": f.LockHolder}
	if !dec.Allowed {
		return out, nil
	}
	// remember which dry run the admin saw; start refuses when a newer one exists by then
	dry := ""
	if r.Action == dr.Promote {
		dry = f.LastDry[r.Mode].ID
	}
	p := d.nonces.Put(dr.Prepared{Request: r, Decision: dec, Hashes: f.Hashes, Verdict: f.Verdict, DryID: dry,
		Settings: dr.SettingsHash(drDir(d.config()))}, time.Now())
	out["nonce"] = p.Nonce
	out["expires"] = p.Expires
	return out, nil
}

// --- Start: check again, lock, hand over to the runner ---

// startReq is the ticket from prepare plus what the admin typed, by token key.
type startReq struct {
	Nonce   string            `json:"nonce"`
	Confirm map[string]string `json:"confirm"`
}

// printable: short plain ASCII only, so typed text cannot carry control characters
var printable = regexp.MustCompile(`^[\x20-\x7e]{0,64}$`)

// drStart starts a prepared action. Every refusal happens before the script runs, and a failure after the lock was
// taken gives the lock back.
func (d *daemon) drStart(body []byte) (any, error) {
	var sr startReq
	if err := strictJSON(body, &sr); err != nil {
		return nil, err
	}
	for k, v := range sr.Confirm {
		if !printable.MatchString(k) || !printable.MatchString(v) {
			return nil, api.Userf("confirmation text not valid")
		}
	}
	// Stops a double click or a second tab from starting it twice. Proven: store_test.go TestNoncesSingleUse.
	p, ok := d.nonces.Take(sr.Nonce, time.Now())
	if !ok {
		return nil, api.Userf("this preview expired or was already used; preview again")
	}
	// Stops a start without the exact typed words. Proven: store_test.go TestCheckTokens.
	if err := dr.CheckTokens(p.Decision.Tokens, sr.Confirm); err != nil {
		return nil, api.Userf(err.Error())
	}
	ctx, cancel := context.WithTimeout(d.ctx, time.Minute)
	defer cancel()
	f, ev, _ := d.gather(ctx, p.Request) // fresh again: nothing may have changed since the preview
	dec := dr.Decide(p.Request, f)
	// Stops running something other than what was shown: script, options, script files, settings, evidence, dry run and
	// the words to type must all be the same as in the preview. (this comparison itself: untested)
	same := dec.Allowed && dec.Script == p.Decision.Script && strings.Join(dec.Args, " ") == strings.Join(p.Decision.Args, " ") &&
		dec.PeerLock == p.Decision.PeerLock && dr.HashesEqual(f.Hashes, p.Hashes) && f.Verdict == p.Verdict && reflect.DeepEqual(dec.Tokens, p.Decision.Tokens) &&
		dec.Override == p.Decision.Override && dr.SettingsHash(drDir(d.config())) == p.Settings &&
		(p.Request.Action != dr.Promote || f.LastDry[p.Request.Mode].ID == p.DryID)
	// the used nonce is gone, so the admin always has to look at a new preview
	if !same {
		reason := "something changed since the preview"
		if !dec.Allowed {
			reason = dec.Reason
		}
		return nil, api.Userf(reason + "; preview again")
	}
	cfg := d.config()
	id := dr.NewID("a")
	// Both locks or none. Stops two actions on the pair at once. Proven: drlock_test.go TestAcquireAllOrderAndRollback,
	// TestConcurrentAcquireOneWins.
	members := []drlock.Member{localLockMember{st: drLock(cfg), override: dec.Override}}
	if dec.PeerLock {
		members = append(members, peerLockMember{ctx: ctx, cfg: cfg, paths: d.peerPaths, notes: d.pluginDir})
	}
	if err := drlock.AcquireAll(members, id, p.Request.Action, drLease); err != nil {
		return nil, api.Userf("DR lock not taken: " + err.Error())
	}
	// gives both locks back when the runner could not be started; after that the runner owns them
	release := func() {
		for _, m := range members {
			_ = m.Release(id)
		}
	}
	spec := RunSpec{ID: id, Server: cfg.ThisServer, Request: p.Request, NoSync: strings.Contains(strings.Join(dec.Args, " "), "--no-final-sync"),
		PeerLock: dec.PeerLock, Hashes: f.Hashes, Verdict: f.Verdict, Evidence: ev, Notes: dec.Notes, SecretDirs: d.secretDirs()}
	if dec.Override {
		spec.Notes = append(spec.Notes, "stale lock taken over: "+f.LockHolder)
	}
	if err := writeSpec(spec); err != nil {
		release()
		return nil, err
	}
	// the runner is this same binary; it gets only the id on its command line and reads the rest from the spec
	self, err := os.Executable()
	if err != nil {
		release()
		return nil, err
	}
	cmd := exec.Command(self, "dr-run", id)
	cmd.Dir, cmd.Env = "/", childEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // survives a daemon restart
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	err = cmd.Start()
	if devnull != nil {
		devnull.Close()
	}
	if err != nil {
		release()
		return nil, err
	}
	go func() { _ = cmd.Wait() }() // reap the runner when it ends, so a dead runner never lingers as a zombie
	d.log("DR action %s started: %s %s (%s)", id, p.Request.Action, p.Request.Mode, strings.Join(dec.Args, " "))
	return map[string]any{"id": id}, nil
}

// secretDirs are the folders whose .env values the runner hides in the output. Read from the DR settings themselves, so
// it also works while the observer is off or has not run yet. Proven: hidden_test.go TestSecretsKnownWithoutObserver.
func (d *daemon) secretDirs() []string {
	cfg := d.config()
	return poolProjects(cfg.DR.ScriptsDir, drDir(cfg))
}

// writeSpec leaves the run spec for the runner, readable by root only. The runner deletes it when it has read it.
func writeSpec(s RunSpec) error {
	if err := os.MkdirAll(drRunDir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	return os.WriteFile(filepath.Join(drRunDir, s.ID+".json"), b, 0o600)
}

// --- Upgrade guard ---

// drBusy: exit 0 when a DR action holds the lock (the plugin refuses to upgrade then).
// Exit 1 means "not busy", and is also the answer when the settings or the lock file cannot be read.
func drBusy(cfgPath string) int {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return 1
	}
	if l, _, err := drLock(cfg).Current(); err == nil && l != nil {
		fmt.Printf("DR action %s (%s) holds the lock (%s)\n", l.ID, l.Action, l.Holder)
		return 0
	}
	return 1
}
