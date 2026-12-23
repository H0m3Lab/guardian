package main

// `guardian run <job>`: what the DR cron lines call once Guardian owns the schedule (M3b, Phase B). It runs the
// same script with the same arguments the old cron line ran, records the run, and exits with the script's exit code so
// the after-success command on the cron line (for example a monitoring heartbeat) behaves exactly as before.

// Called by cron as root. Reads the settings, the pause flag, the DR lock and the scripts; runs one script; writes one
// line to jobs.jsonl. The only argument is a job name from a fixed list. Untrusted input: the script's output.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/sched"
	"github.com/H0m3Lab/guardian/internal/store"
)

// exitPaused: the job was skipped because the schedule is paused (no after-success push, so a monitoring heartbeat shows it).
const exitPaused = 75

// exitScript70: the job's script itself exited 70, which on the cron line means "Guardian could not run it".
const exitScript70 = 71

// exitUnsafe: Guardian refused the script (someone other than root could have changed it). Never 70, or cron would run it.
const exitUnsafe = 72

// childEnv is the whole environment DR scripts and helpers get (nothing of the caller's is passed on).
var childEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C"}

// --- Pause flag and job history ---

// pausedFlag exists while the DR schedule is paused on this server.
func pausedFlag(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "schedule-paused")
}

// JobRun is one line of jobs.jsonl.
type JobRun struct {
	Job     string    `json:"job"`
	Start   time.Time `json:"start"`
	Seconds float64   `json:"seconds"`
	Exit    int       `json:"exit"`
	Paused  bool      `json:"paused,omitempty"`
	Note    string    `json:"note,omitempty"`
	Tail    []string  `json:"tail,omitempty"` // last output lines, only when the job failed (secrets hidden)
}

const jobsFile = "jobs.jsonl"

// jobsDir: the data dir on the pool (100+ runs a day: not the flash); RAM when the pool is not there.
func jobsDir(cfg *config.Config) string {
	if cfg != nil && cfg.DataDir != "" && dirUsable(cfg.DataDir) {
		return cfg.DataDir
	}
	return "/var/log/guardian"
}

// --- One scheduled run ---

// schedRun returns the script's exit code (70 becomes exitScript70), or exitPaused / exitUnsafe when it was skipped or
// refused. Exit 70 (sched.ExitCannotRun) tells the cron line to run the plain script itself, so a broken Guardian never
// stops replication.
func schedRun(cfgPath string, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: guardian run frequent|nightly|sync|check")
		return 2
	}
	// Stops cron text from naming any other script. Proven: sched_test.go TestParseManagedLineRejectsUnknownJob (the job
	// list; this call itself: untested).
	job, ok := sched.Lookup(args[0])
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown job")
		return 2
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil || cfg.DR.ScriptsDir == "" {
		// cannot know the scripts folder: let the cron line run the plain script (exit 70), DR must not stop
		fmt.Fprintln(os.Stderr, "config:", err)
		return sched.ExitCannotRun
	}
	dir := cfg.DR.ScriptsDir
	rec := JobRun{Job: job.Name, Start: time.Now().UTC()}
	save := func() { appendJobRun(jobsDir(cfg), rec) } // a failed history write never changes the exit code
	if _, err := os.Stat(pausedFlag(cfgPath)); err == nil {
		rec.Paused, rec.Exit, rec.Note = true, exitPaused, "skipped: DR schedule paused"
		save()
		return exitPaused
	}
	// a promote/demote in progress (on this server or held by the peer) owns the pair: replication or a config
	// sync now could copy half-switched data (team review 2026-12-09). Skipped like a pause; a stale lease never
	// stops DR, and drills / dry runs don't block the schedule.
	if l, st, err := drLock(cfg).Current(); err == nil && l != nil && st == "held" && (l.Action == string(dr.Promote) || l.Action == string(dr.Demote)) {
		rec.Exit, rec.Note = exitPaused, "skipped: a "+l.Action+" is running"
		save()
		return exitPaused
	}

	// runs as root every 15 minutes: refuse a script that someone else could have changed. Not exit 70: the cron line
	// must not run it either. Proven: store_test.go TestCheckScriptUnsafe, harness scenarios-m3c.
	if err := dr.CheckScript(dir, job.Script); err != nil && !errors.Is(err, dr.ErrNoScript) {
		rec.Exit, rec.Note = exitUnsafe, "refused: "+err.Error()
		save()
		fmt.Fprintln(os.Stderr, rec.Note)
		return exitUnsafe
	}

	// --- Run it, keep the last lines only when it failed ---
	red := dr.NewRedactor(dr.EnvSecrets(poolProjects(dir, drDir(cfg))))
	cmd := exec.Command(filepath.Join(dir, job.Script), job.Args...)
	cmd.Dir, cmd.Env = "/", childEnv
	// output goes to a private temp file (never a pipe: a background child can neither hang this run nor die of SIGPIPE)
	out, err := os.CreateTemp("", "guardian-job-*.out")
	if err != nil {
		rec.Exit, rec.Note = sched.ExitCannotRun, "temp file: "+err.Error()
		save()
		return rec.Exit
	}
	defer os.Remove(out.Name())
	defer out.Close()
	cmd.Stdout, cmd.Stderr = out, out
	err = cmd.Run()
	rec.Seconds = time.Since(rec.Start).Round(100 * time.Millisecond).Seconds()
	if err != nil {
		rec.Exit = 1
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() >= 0 {
			rec.Exit = ee.ExitCode()
			if rec.Exit == sched.ExitCannotRun {
				// the script itself said 70: never let the cron line read that as "Guardian could not run it"
				// and run the script a second time (team review 2026-12-09)
				rec.Exit, rec.Note = exitScript70, "the script exited 70 (reported as 71)"
			}
		} else if !ok {
			rec.Exit, rec.Note = sched.ExitCannotRun, "start: "+err.Error() // the cron line then runs the plain script
		}
		rec.Tail = lastLines(out.Name(), 20, red)
	}
	save()
	return rec.Exit
}

// --- History and output helpers ---

// appendJobRun adds one record under an exclusive lock (two jobs often finish in the same minute: 01:45, 07:00).
// The lock is a separate file because the log itself can be rewritten when it gets too big. Any failure drops the record.
func appendJobRun(dir string, rec JobRun) {
	st, err := store.Open(dir)
	if err != nil {
		return
	}
	lf, err := os.OpenFile(filepath.Join(dir, "jobs.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return
	}
	defer lf.Close()
	if syscall.Flock(int(lf.Fd()), syscall.LOCK_EX) != nil {
		return
	}
	_ = st.AppendLine(jobsFile, rec, 1<<20)
}

// maxJobOutput is how much of a job's output is filtered to find its last lines.
const maxJobOutput = 8 << 20

// lastLines returns the last n lines of the file, secrets hidden. The filter sees whole lines from far before the end (at
// most the last 8 MiB, without the line that this cuts): a line cut in two, or a key block whose first line is missing,
// would get through it. Proven: hidden_test.go TestLastLinesHideSecretsInLongOutput.
func lastLines(path string, n int, red *dr.Redactor) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	cut := false
	if fi, err := f.Stat(); err == nil && fi.Size() > maxJobOutput {
		_, err = f.Seek(-maxJobOutput, io.SeekEnd)
		cut = err == nil
	}
	var tail []string
	lines := &dr.LineWriter{Emit: func(l string) {
		if cut { // the rest of a line whose start was not read
			cut = false
			return
		}
		tail = append(tail, red.Line(l))
		if len(tail) > n {
			tail = tail[1:]
		}
	}}
	_, _ = io.Copy(lines, f)
	lines.Flush()
	return tail
}

// poolProjects: <pool>/projects from the DR settings (dr.conf or standby-lib.sh), for the .env secret list.
// Settings that cannot be read give nil: the output is then filtered by shape only.
func poolProjects(scriptsDir, drDir string) []string {
	v, _, _, err := drobs.ReadLib("/", scriptsDir, drDir)
	if err != nil {
		return nil
	}
	return drobs.ProjectDirs(v)
}
