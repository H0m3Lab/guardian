// The runner of one DR action (`guardian dr-run <id>`). The daemon starts it in its own session, so a daemon restart or
// a closed browser never stops a promote or demote halfway.
//
// Reads the run spec in RAM (deleted at once), the settings and the DR scripts. Runs one script as root. Writes the
// history and a shortened output on the flash, the full redacted output in RAM, and renews the DR locks. Untrusted input:
// the script's output, which can hold passwords.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drlock"
	"github.com/H0m3Lab/guardian/internal/peer"
)

func peerPathsFor(cfgPath string) peer.Paths { return peer.DefaultPaths(filepath.Dir(cfgPath)) }

// --- The run, from spec to result ---

// drRun is the detached runner of one DR action (`guardian dr-run <id>`, started by the daemon with setsid).
// It owns the script process: this server's lock lives as long as this process or the script it started.
// Exit 0 = the script ran to its end (its own exit code is in the history); 1 or 2 = it was not run.
// Exit codes Guardian itself writes to the history: 95 lost track of the script, 96 could not start it, 97 script
// check failed, 98 not a valid action or lock lost.
func drRun(cfgPath string, args []string) int {
	// the id becomes part of file names: only the exact shape passes (untested)
	if len(args) != 1 || !runIDRE.MatchString(args[0]) {
		return 2
	}
	id := args[0]
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return 1
	}
	pluginDir := filepath.Dir(cfgPath)
	specPath := filepath.Join(drRunDir, id+".json")
	b, err := os.ReadFile(specPath)
	if err != nil {
		return 1
	}
	var spec RunSpec
	if err := json.Unmarshal(b, &spec); err != nil || spec.ID != id {
		return 1
	}
	_ = os.Remove(specPath)
	hist := drHistory(pluginDir)
	lock := drLock(cfg)
	ctx := context.Background()
	peerM := peerLockMember{ctx: ctx, cfg: cfg, paths: peerPathsFor(cfgPath)}
	// a peer lock that cannot be given back is only logged: it expires there and then shows as stale
	releaseAll := func() {
		if spec.PeerLock {
			if err := peerM.Release(id); err != nil {
				appendLog("dr-run %s: peer lock release: %v", id, err)
			}
		}
		_ = lock.Release(id, cfg.ThisServer)
	}
	// one "finished" line per run; without it the page shows the outcome as unknown
	finish := func(start time.Time, exit int, extra func(*dr.Record)) {
		r := dr.Record{ID: id, Event: "finished", Server: cfg.ThisServer, Request: spec.Request, At: time.Now().UTC(),
			Exit: &exit, Seconds: int(time.Since(start).Seconds())}
		if extra != nil {
			extra(&r)
		}
		if err := hist.Append(r); err != nil {
			appendLog("dr-run %s: history: %v", id, err)
		}
	}
	// built again from the fixed words, never taken from the spec as a command. Proven: drrun_test.go TestArgvOnlyFromEnum
	script, argv, err := Argv(spec.Request, spec.NoSync)
	start := time.Now()
	pid := os.Getpid()
	pst, _ := drlock.ProcStart(pid)
	started := dr.Record{ID: id, Event: "started", Server: cfg.ThisServer, Request: spec.Request, Script: script, Args: argv,
		At: start.UTC(), Hashes: spec.Hashes, Verdict: spec.Verdict, Evidence: spec.Evidence, Notes: spec.Notes, Pid: pid, PidStart: pst}
	// the start record reaches the flash before the script runs
	if herr := hist.Append(started); herr != nil {
		appendLog("dr-run %s: history: %v", id, herr)
		releaseAll()
		return 1
	}
	if err != nil {
		finish(start, 98, func(r *dr.Record) { r.Tail = []string{"not a valid action"} })
		releaseAll()
		return 1
	}
	// From here the lock lives as long as this process, not until a time.
	// Proven: drlock_test.go TestLocalRunnerHoldsWhileAlive.
	if err := lock.AttachRunner(id, cfg.ThisServer, pid, pst); err != nil {
		finish(start, 98, func(r *dr.Record) { r.Tail = []string{"lock lost before start: " + err.Error()} })
		releaseAll()
		return 1
	}
	// the files that run now must be the files that were checked
	// Stops a script swapped after the preview, or one that others can write. Proven: store_test.go TestCheckScripts (the
	// file check; the comparison with the preview: untested).
	if h, err := dr.CheckScripts(cfg.DR.ScriptsDir); err != nil || !dr.HashesEqual(h, spec.Hashes) {
		why := "the DR scripts changed between the preview and the start; nothing was run"
		if err != nil {
			why = "DR scripts not usable: " + err.Error()
		}
		finish(start, 97, func(r *dr.Record) { r.Tail = []string{why} })
		releaseAll()
		return 1
	}

	// --- Output: hide secrets first, then keep and show ---
	red := dr.NewRedactor(dr.EnvSecrets(spec.SecretDirs))
	capped := &dr.Capped{Head: 64 << 10, Tail: 192 << 10}
	_ = os.MkdirAll(drRAMLogDir, 0o700)
	ramLog, _ := os.OpenFile(filepath.Join(drRAMLogDir, id+".log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	flashLog := filepath.Join(pluginDir, "actions", id+".log")
	_ = os.MkdirAll(filepath.Dir(flashLog), 0o700)
	var mu sync.Mutex
	stillAnswers := false
	// Every line goes through here, so the log, the history and the page only get filtered text. The one unfiltered copy is
	// the root-only .raw file below, deleted when the run ends.
	// Proven: redact_test.go TestRedactorHidesCredentialShapes (the filter; that every line passes: untested)
	emit := func(line string) {
		line = red.Line(line)
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(line, dr.StillAnswersPrefix) {
			stillAnswers = true
		}
		capped.Add(line)
		if ramLog != nil {
			fmt.Fprintln(ramLog, line)
		}
	}
	// the flash copy is small and replaced by rename, so a power cut leaves the previous copy
	saveFlash := func() {
		mu.Lock()
		s := capped.String()
		mu.Unlock()
		tmp := flashLog + ".tmp"
		if os.WriteFile(tmp, []byte(s), 0o600) == nil {
			_ = os.Rename(tmp, flashLog)
		}
	}
	emit(fmt.Sprintf("[guardian] %s: %s %s", time.Now().Format("2006-01-02 15:04:05"), script, strings.Join(argv, " ")))
	for _, n := range spec.Notes {
		emit("[guardian] note: " + n)
	}

	// --- Start the script ---
	cmd := exec.Command(filepath.Join(cfg.DR.ScriptsDir, script), argv...)
	cmd.Dir = "/"
	cmd.Env = childEnv
	// Output goes to a private file that the runner follows, never a pipe (team review 2026-12-09): a background
	// child holding the pipe hung the runner with the lock held, and a killed runner sent the script SIGPIPE.
	// The script gets its own process group, recorded on the lease, so the lock stays held while it lives.
	rawPath := filepath.Join(drRAMLogDir, id+".raw")
	pw, err := os.OpenFile(rawPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		emit("[guardian] could not start: output file: " + err.Error())
		saveFlash()
		finish(start, 96, func(r *dr.Record) { r.Tail = capped.LastLines(60) })
		releaseAll()
		return 1
	}
	defer os.Remove(rawPath)
	cmd.Stdout, cmd.Stderr = pw, pw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		pw.Close()
		emit("[guardian] could not start: " + err.Error())
		saveFlash()
		finish(start, 96, func(r *dr.Record) { r.Tail = capped.LastLines(60) })
		releaseAll()
		return 1
	}
	pw.Close()
	// The script itself keeps the lock too, so a killed runner does not free it under a running promote.
	// Proven: drlock_test.go TestScriptGroupHoldsAfterRunnerDies.
	groupStart, ok := drlock.ProcStart(cmd.Process.Pid)
	if !ok {
		emit("[guardian] note: could not read the script's start time; the lock follows the runner only")
	} else if err := lock.AttachGroup(id, cfg.ThisServer, cmd.Process.Pid, groupStart); err != nil {
		emit("[guardian] note: could not record the script on the lock: " + err.Error())
	}
	// --- While it runs: flash copy, lock renewal, reading the output ---
	done := make(chan struct{})
	go func() { // flash copy of the output every 15 s, peer lease renewed every minute
		flash := time.NewTicker(15 * time.Second)
		renew := time.NewTicker(time.Minute)
		defer flash.Stop()
		defer renew.Stop()
		lost := false
		for {
			select {
			case <-done:
				return
			case <-flash.C:
				saveFlash()
			case <-renew.C:
				_, _ = lock.Renew(id, cfg.ThisServer, drLease)
				if spec.PeerLock {
					if err := peerM.Renew(id); err != nil && !lost {
						lost = true
						emit("[guardian] peer lock lost: " + err.Error() + " (the action goes on; retrying)")
					} else if err == nil && lost {
						lost = false
						emit("[guardian] peer lock renewed again")
					}
				}
			}
		}
	}()
	// drainUntil is safe to read in the goroutine because closing exited comes after it is set
	exited := make(chan struct{})
	var drainUntil time.Time // set before exited is closed
	followed := make(chan struct{})
	go func() { // follow the output file until the script has exited and everything written so far is read
		defer close(followed)
		f, err := os.Open(rawPath)
		if err != nil {
			return
		}
		defer f.Close()
		rd := bufio.NewReaderSize(f, 64<<10)
		var part []byte
		last := false
		for {
			chunk, err := rd.ReadSlice('\n')
			part = append(part, chunk...)
			switch {
			case err == nil:
				emit(strings.TrimRight(string(part), "\r\n"))
				part = part[:0]
			case errors.Is(err, bufio.ErrBufferFull):
				emit(string(part)) // a very long line is shown in 64 KiB pieces, never blocks
				part = part[:0]
			default: // end of what is written so far
				if last {
					if len(part) > 0 {
						emit(string(part))
					}
					return
				}
				select {
				case <-exited:
					// the script has exited, but its helpers (the scripts' "exec > >(tee ...)") may still be writing
					// the final lines, e.g. "old primary still answers" (review r2): read on while any of them lives,
					// at most 5 s, so a leftover background child can't keep the runner here
					if time.Now().Before(drainUntil) && drlock.GroupAlive(cmd.Process.Pid, groupStart) {
						time.Sleep(100 * time.Millisecond)
						continue
					}
					last = true // one more pass picks up the final writes
				case <-time.After(200 * time.Millisecond):
				}
			}
		}
	}()
	werr := cmd.Wait() // returns when the script exits, even if a background child still holds the output file
	drainUntil = time.Now().Add(5 * time.Second)
	close(exited)
	<-followed
	close(done)
	// --- Result: exit code, state of both servers, history, locks ---
	exit := 0
	var ee *exec.ExitError
	if errors.As(werr, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			exit = 128 + int(ws.Signal())
		} else {
			exit = ee.ExitCode()
		}
	} else if werr != nil {
		exit = 95
	}
	// the hashes after the run show whether the scripts changed while it ran
	endHashes, _ := dr.CheckScripts(cfg.DR.ScriptsDir)
	var after []string
	if spec.Request.Action == dr.Promote || spec.Request.Action == dr.Demote { // always: success can hide a stopped app
		after = stateAfter(ctx, cfg, peerPathsFor(cfgPath))
		for _, l := range after {
			emit("[guardian] after: " + l)
		}
	}
	emit(fmt.Sprintf("[guardian] finished with exit code %d after %s", exit, time.Since(start).Round(time.Second)))
	saveFlash()
	if ramLog != nil {
		ramLog.Close()
	}
	finish(start, exit, func(r *dr.Record) {
		r.HashesEnd, r.After = endHashes, after
		r.StillAnswers = exit == 1 && stillAnswers && spec.Request.Action == dr.DryRun && spec.Request.Mode == "emergency"
		mu.Lock()
		r.Tail = capped.LastLines(60)
		mu.Unlock()
	})
	releaseAll()
	return 0
}

// --- State of both servers afterwards ---

// stateAfter re-reads both servers after every promote/demote, so services that ended up stopped are visible
// (SRE-F5: demote.sh stops every app before its final sync).
func stateAfter(ctx context.Context, cfg *config.Config, paths peer.Paths) []string {
	line := func(m MemberFacts) string {
		c := fmt.Sprintf("%d containers running", m.Containers)
		if m.Containers < 0 {
			c = "Docker not running"
		}
		s := fmt.Sprintf("%s: role %s, %s", m.Server, m.Role, c)
		if m.Role == "primary" && m.Containers <= 0 {
			s += " – services are DOWN; see: After a failed promote or demote, in the DR setup guide"
		}
		return s
	}
	out := []string{line(localMemberFacts(cfg))}
	if pm, _, err := peerMemberFacts(ctx, cfg, paths); err == nil {
		out = append(out, line(*pm))
	} else {
		out = append(out, cfg.DR.PairPeer+": not reachable ("+err.Error()+")")
	}
	return out
}
