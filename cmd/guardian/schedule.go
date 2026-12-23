package main

// DR schedule takeover (M3b, Phase B): switch the existing DR cron file to lines that run through `guardian run`,
// switch it back, pause/resume.

// Called by the DR page and by the plugin's remove script. Writes the DR cron file and its rollback copy on the flash and
// runs Unraid's update_cron. Untrusted input: the page's request, and the cron file itself, because its lines run as
// root: only known lines are taken over.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/api"
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/sched"
)

// The rollback copy must NOT end in .cron: update_cron schedules every /boot/config/plugins/*/*.cron.
const scheduleCopyName = "schedule-original.cron.bak"

// Overridable in tests / the harness.
var (
	updateCronBin = "/usr/local/sbin/update_cron"
	cronRootFile  = "/etc/cron.d/root"
)

// --- Files: rollback copy and safe writes ---

// scheduleCopy is the path of the rollback copy.
func scheduleCopy(pluginDir string) string { return filepath.Join(pluginDir, scheduleCopyName) }

// writeDurable: temp file in the same folder (never named *.cron), fsync, rename, fsync the folder.
// Stops a power cut from leaving half a schedule on the flash: the old file stays until the new one is complete. (untested)
func writeDurable(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// sum is the SHA-256 as hex, to notice a rollback copy that was changed.
func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// --- The live crontab ---

// updateCron makes Unraid rebuild the live crontab from the *.cron files.
func updateCron() error {
	// through bash: Unraid's update_cron starts with "#/bin/bash" (no "!"), so it cannot be exec'd directly
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := helper(ctx, "/bin/bash", updateCronBin).CombinedOutput()
	if err != nil {
		return fmt.Errorf("update_cron: %v %s", err, clipStr(strings.TrimSpace(string(out)), 200))
	}
	return nil
}

// cronCounts: how often each job is scheduled in the live crontab, managed vs. old shape.
func cronCounts(scriptsDir string) (managed, old map[string]int, err error) {
	b, err := os.ReadFile(cronRootFile)
	if err != nil {
		return nil, nil, err
	}
	managed, old = map[string]int{}, map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		if _, job, _, ok := sched.ParseManagedLine(l); ok {
			managed[job]++
			continue
		}
		if lines, _, _ := sched.ParseOriginal(l, scriptsDir); len(lines) == 1 {
			old[lines[0].Job]++
		}
	}
	return managed, old, nil
}

// verifyLive: every job of the file is in the live crontab exactly once, in the expected shape.
// Stops a job from running twice (both kinds of line) or not at all after a switch. (untested)
func verifyLive(lines []sched.Line, scriptsDir string, wantManaged bool) error {
	managed, old, err := cronCounts(scriptsDir)
	if err != nil {
		return err
	}
	for _, l := range lines {
		m, o := managed[l.Job], old[l.Job]
		if (wantManaged && (m != 1 || o != 0)) || (!wantManaged && (m != 0 || o != 1)) {
			return fmt.Errorf("live schedule for %q: %d Guardian line(s), %d plain line(s) (want exactly one %s)", l.Job, m, o,
				map[bool]string{true: "Guardian line", false: "plain line"}[wantManaged])
		}
	}
	return nil
}

// --- What the DR page shows ---

// schedState is the schedule part of the DR page.
type schedState struct {
	File      string   `json:"file"`
	State     string   `json:"state"` // cron | guardian | missing | unknown-lines
	Unknown   []string `json:"unknown,omitempty"`
	Preview   string   `json:"preview,omitempty"` // the file after switching on
	Current   string   `json:"current,omitempty"` // the file now
	HasCopy   bool     `json:"has_copy"`          // rollback copy present
	Paused    bool     `json:"paused"`
	PausedAt  string   `json:"paused_at,omitempty"`
	LiveError string   `json:"live_error,omitempty"` // live crontab does not match the file
	Jobs      []any    `json:"jobs"`
}

// scheduleState only reads. A schedule with lines Guardian does not know is shown as it is and gets no preview.
func scheduleState(cfg *config.Config, pluginDir, cfgPath string) schedState {
	s := schedState{File: cfg.DR.CronFile, State: "missing", Jobs: []any{}}
	if fi, err := os.Stat(pausedFlag(cfgPath)); err == nil {
		s.Paused, s.PausedAt = true, fi.ModTime().UTC().Format(time.RFC3339)
	}
	_, err := os.Stat(scheduleCopy(pluginDir))
	s.HasCopy = err == nil
	if cfg.DR.CronFile == "" || cfg.DR.ScriptsDir == "" {
		return s
	}
	b, err := os.ReadFile(cfg.DR.CronFile)
	if err != nil {
		return s
	}
	s.Current = string(b)
	var lines []sched.Line
	if sched.IsManaged(s.Current) {
		s.State = "guardian"
		for _, l := range strings.Split(s.Current, "\n") {
			if spec, job, after, ok := sched.ParseManagedLine(l); ok {
				lines = append(lines, sched.Line{Spec: spec, Job: job, After: after})
			}
		}
	} else {
		var comments []string
		lines, comments, s.Unknown = sched.ParseOriginal(s.Current, cfg.DR.ScriptsDir)
		s.State = "cron"
		if len(s.Unknown) > 0 || len(lines) == 0 {
			s.State = "unknown-lines"
		} else {
			s.Preview = sched.Render(lines, comments, cfg.DR.ScriptsDir)
		}
	}
	if len(lines) > 0 {
		if err := verifyLive(lines, cfg.DR.ScriptsDir, s.State == "guardian"); err != nil {
			s.LiveError = err.Error()
		}
	}
	last := lastJobRuns(cfg)
	for _, l := range lines {
		j, _ := sched.Lookup(l.Job)
		s.Jobs = append(s.Jobs, map[string]any{"job": l.Job, "spec": l.Spec, "script": strings.TrimSpace(j.Script + " " + strings.Join(j.Args, " ")),
			"after": l.After, "last": last[l.Job]})
	}
	return s
}

// lastJobRuns: newest record per job (and, when it failed, the newest success) from jobs.jsonl.
func lastJobRuns(cfg *config.Config) map[string]map[string]any {
	out := map[string]map[string]any{}
	txt, err := drobs.ReadTail(filepath.Join(jobsDir(cfg), jobsFile), 256<<10)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(txt, "\n") {
		var r JobRun
		if json.Unmarshal([]byte(l), &r) != nil || r.Job == "" {
			continue
		}
		m := out[r.Job]
		if m == nil {
			m = map[string]any{}
			out[r.Job] = m
		}
		m["last"] = r
		if r.Exit == 0 {
			m["last_ok"] = r.Start
		}
	}
	return out
}

// --- Switch on, switch off, pause ---

var errLockHeld = errors.New("a DR action is running: switch the schedule when it has finished")

// scheduleOn rewrites the DR cron file to run through Guardian (one schedule, verified live), with a rollback copy.
// Order: refuse what is not understood, save the copy, write, update cron, check the live result. Whatever fails after
// the write puts the original back.
func scheduleOn(cfg *config.Config, pluginDir string) error {
	if cfg.DR.CronFile == "" || cfg.DR.ScriptsDir == "" {
		return errors.New("the DR schedule file and scripts folder are not set")
	}
	if l, _, err := drLock(cfg).Current(); err == nil && l != nil {
		return errLockHeld
	}
	orig, err := os.ReadFile(cfg.DR.CronFile)
	if err != nil {
		return fmt.Errorf("read the DR schedule: %v", err)
	}
	if sched.IsManaged(string(orig)) {
		return errors.New("Guardian already runs the DR schedule here")
	}
	// Stops the takeover of a file with any other line in it. Proven: sched_test.go TestParseOriginalRefusesUnknown.
	lines, comments, unknown := sched.ParseOriginal(string(orig), cfg.DR.ScriptsDir)
	if len(unknown) > 0 || len(lines) == 0 {
		return fmt.Errorf("the schedule has lines Guardian does not know, nothing changed: %s", clipStr(strings.Join(unknown, " | "), 300))
	}
	// rollback copy: keep an older, different copy under a dated name
	cp := scheduleCopy(pluginDir)
	if old, err := os.ReadFile(cp); err == nil && string(old) != string(orig) {
		if err := os.Rename(cp, cp+"-"+time.Now().UTC().Format("20060102-150405")); err != nil {
			return fmt.Errorf("keep the older copy: %v", err)
		}
	}
	if err := writeDurable(cp, orig); err != nil {
		return fmt.Errorf("save the rollback copy: %v", err)
	}
	if err := writeDurable(cp+".sha256", []byte(sum(orig)+"\n")); err != nil {
		return fmt.Errorf("save the rollback copy: %v", err)
	}
	if err := writeDurable(cfg.DR.CronFile, []byte(sched.Render(lines, comments, cfg.DR.ScriptsDir))); err != nil {
		return fmt.Errorf("write the schedule: %v", err)
	}
	if err := updateCron(); err != nil {
		return restoreAfter(cfg, orig, lines, err)
	}
	if err := verifyLive(lines, cfg.DR.ScriptsDir, true); err != nil {
		return restoreAfter(cfg, orig, lines, err)
	}
	return nil
}

// restoreAfter puts the original back after a failed switch. It always returns an error: the cause, and whether the
// original is running again.
func restoreAfter(cfg *config.Config, orig []byte, lines []sched.Line, cause error) error {
	if err := writeDurable(cfg.DR.CronFile, orig); err != nil {
		return fmt.Errorf("%v; RESTORING THE ORIGINAL SCHEDULE FAILED: %v (copy in %s)", cause, err, scheduleCopyName)
	}
	_ = updateCron()
	if err := verifyLive(lines, cfg.DR.ScriptsDir, false); err != nil {
		return fmt.Errorf("%v; original written back but the live schedule does not match: %v", cause, err)
	}
	return fmt.Errorf("switch refused, original schedule back in place: %v", cause)
}

// scheduleOff writes the rollback copy back (checked against its sha256) and verifies the live crontab.
// ignoreLock is for plugin removal only: it goes on during a DR action and without the checksum file, because leaving
// lines behind that call a removed plugin is worse.
func scheduleOff(cfg *config.Config, pluginDir string, ignoreLock bool) error {
	if cfg.DR.CronFile == "" || cfg.DR.ScriptsDir == "" {
		return errors.New("the DR schedule file and scripts folder are not set")
	}
	if !ignoreLock {
		if l, _, err := drLock(cfg).Current(); err == nil && l != nil {
			return errLockHeld
		}
	}
	cur, err := os.ReadFile(cfg.DR.CronFile)
	if err == nil && !sched.IsManaged(string(cur)) {
		return errors.New("the DR schedule already runs from plain cron here")
	}
	cp := scheduleCopy(pluginDir)
	orig, err := os.ReadFile(cp)
	if err != nil {
		return fmt.Errorf("no rollback copy (%s): %v", scheduleCopyName, err)
	}
	// Stops a changed copy from becoming root's schedule. The parse check below is the second guard. (untested)
	want, werr := os.ReadFile(cp + ".sha256")
	if werr == nil && strings.TrimSpace(string(want)) != sum(orig) {
		return errors.New("the rollback copy changed since it was saved: restore it by hand (see the runbook)")
	}
	if werr != nil && !ignoreLock { // plugin removal still restores (the parse check below guards it)
		return errors.New("the rollback copy's checksum file is missing: restore it by hand (see the runbook)")
	}
	lines, _, unknown := sched.ParseOriginal(string(orig), cfg.DR.ScriptsDir)
	if sched.IsManaged(string(orig)) || len(unknown) > 0 || len(lines) == 0 {
		return errors.New("the rollback copy is not a plain DR schedule: restore it by hand (see the runbook)")
	}
	if err := writeDurable(cfg.DR.CronFile, orig); err != nil {
		return fmt.Errorf("write the schedule: %v", err)
	}
	if err := updateCron(); err != nil {
		return err
	}
	return verifyLive(lines, cfg.DR.ScriptsDir, false)
}

// schedulePause sets or removes the flag that schedRun looks at. The cron lines stay as they are.
func schedulePause(cfgPath string, on bool) error {
	if !on {
		if err := os.Remove(pausedFlag(cfgPath)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return writeDurable(pausedFlag(cfgPath), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"))
}

// --- Entry points: the page and the remove script ---

// schedulePost handles schedule-on/off/pause/resume from the page; all but resume need the typed server name.
// Stops a misclick, and a click on the wrong server's page: the typed name must match. A body that is not JSON leaves
// the name empty, so it is refused too. (untested)
func (d *daemon) schedulePost(action string, body []byte) (any, error) {
	var in struct {
		Confirm string `json:"confirm"`
	}
	_ = json.Unmarshal(body, &in)
	cfg := d.config()
	if action != "schedule-resume" && in.Confirm != cfg.ThisServer {
		return nil, api.Userf(fmt.Sprintf("type this server's name (%s) exactly to confirm", cfg.ThisServer))
	}
	var err error
	switch action {
	case "schedule-on":
		err = scheduleOn(cfg, d.pluginDir)
	case "schedule-off":
		err = scheduleOff(cfg, d.pluginDir, false)
	case "schedule-pause":
		// plain cron starts the scripts itself and never looks at the pause: saying "paused" would be false
		if st := scheduleState(cfg, d.pluginDir, d.cfgPath).State; st != "guardian" {
			err = errors.New("Guardian does not run this schedule, so it cannot pause it: let Guardian run it first, or edit the schedule file")
		} else {
			err = schedulePause(d.cfgPath, true)
		}
	case "schedule-resume":
		err = schedulePause(d.cfgPath, false)
	}
	d.log("DR schedule %s by the page: %v", strings.TrimPrefix(action, "schedule-"), errOK(err))
	if err != nil {
		return nil, api.Userf(clipStr(err.Error(), 400))
	}
	return map[string]any{"ok": true, "schedule": scheduleState(cfg, d.pluginDir, d.cfgPath)}, nil
}

// errOK is the result for the log.
func errOK(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// scheduleRestoreCLI: `guardian schedule-restore` — used by the plugin remove script (never leave a schedule that
// depends on a removed plugin; the cron line would fall back anyway). Exit 0 when nothing to do or restored.
// Settings that cannot be read also give 0: the schedule file is not known then, so there is nothing it can do.
func scheduleRestoreCLI(cfgPath string) int {
	cfg, err := loadConfig(cfgPath)
	if err != nil || cfg.DR.CronFile == "" {
		return 0
	}
	b, err := os.ReadFile(cfg.DR.CronFile)
	if err != nil || !sched.IsManaged(string(b)) {
		return 0
	}
	if err := scheduleOff(cfg, filepath.Dir(cfgPath), true); err != nil {
		fmt.Fprintln(os.Stderr, "Guardian: could not restore the original DR schedule:", err)
		return 1
	}
	fmt.Println("Guardian: original DR schedule restored")
	return 0
}
