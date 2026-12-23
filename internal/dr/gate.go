// gate.go: the rules for DR actions. Decide says whether a drill, dry run, promote or demote may run, with which
// script arguments, and what the admin has to type first.
// Called by cmd/guardian/drdaemon.go twice per action: at the preview and again at the start, each time with fresh
// facts. Pure rules: reads no files, uses no network, runs nothing.
// Untrusted: the Request (from the page) and what the other server says about itself (PeerRole, PeerHashes).

package dr

import (
	"fmt"
	"sort"
	"time"
)

// --- Actions and limits ---

// Actions the page can start. Every one runs an existing script unchanged.
const (
	Drill   = "drill"
	DryRun  = "promote-dry-run"
	Promote = "promote"
	Demote  = "demote"
)

// DryRunWindow: a real promote needs a passing dry run of the same mode, on this server, this recent.
const DryRunWindow = 15 * time.Minute

// StillAnswersPrefix is the exact line promote.sh logs when an emergency promote refuses because the old primary
// still answers (frozen on purpose: a test pins it to the script text).
const StillAnswersPrefix = "ABORT: old primary still answers on:"

// Request is what the page asks for. The command line is built from these fields only (Argv in
// cmd/guardian/drdaemon.go), never from text the page sends.
type Request struct {
	Action string `json:"action"`
	Mode   string `json:"mode,omitempty"`  // promote / dry run: planned | emergency
	Force  bool   `json:"force,omitempty"` // emergency promote only
}

// --- Facts the rules look at ---

// DryRunResult is the last finished promote dry run of one mode on this server.
type DryRunResult struct {
	ID           string            `json:"id"`
	Mode         string            `json:"mode"`
	Finished     time.Time         `json:"finished"`
	Exit         int               `json:"exit"`
	StillAnswers bool              `json:"still_answers"` // refused only because the old primary answers
	Hashes       map[string]string `json:"hashes"`
	Verdict      string            `json:"verdict"` // evidence verdict when it ran
}

// Evidence verdicts about the other pair member.
const (
	VerdictAnswers      = "answers"       // something on the network answers for it
	VerdictConfirmedOff = "confirmed-off" // fresh BMC reading says off and nothing answers
	VerdictUnknown      = "unknown"       // nothing answers, power state not known
	VerdictConflict     = "conflict"      // BMC says off but something answers: do not force
)

// Facts is everything the rules need, gathered fresh at prepare and again at start.
type Facts struct {
	This           string
	PairPeer       string
	Role           string // this server: primary | standby | fenced | unknown
	ScriptsProblem string // non-empty: scripts dir/ownership/permissions not acceptable
	Hashes         map[string]string

	PeerReachable bool   // a fresh check of all the peer's addresses
	PeerRole      string // from the peer's own report when reachable
	PeerHashes    map[string]string

	LockState  string // "" | held | stale (this server's lock, held by someone else)
	LockHolder string

	LastDry        map[string]DryRunResult // by mode
	Verdict        string
	LastReplicated time.Time
	Now            time.Time
}

// --- The answer: allowed or not, and what to type ---

// Token is one thing the admin has to type before start.
type Token struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Want  string `json:"want"`
}

// Decision is the answer to one request. The start goes on only when a fresh Decision still matches the one the admin
// saw at the preview.
type Decision struct {
	Allowed  bool     `json:"allowed"`
	Reason   string   `json:"reason,omitempty"`
	Script   string   `json:"script,omitempty"`
	Args     []string `json:"args,omitempty"`
	PeerLock bool     `json:"peer_lock"` // take the pair member's lease as well
	Override bool     `json:"override"`  // a stale (or the peer's) lease is taken over
	Tokens   []Token  `json:"tokens"`
	Notes    []string `json:"notes,omitempty"` // shown on the page and written to the action record
	Warnings []string `json:"warnings,omitempty"`
}

// refuse is a Decision that says no, with the reason the page shows.
func refuse(format string, a ...any) Decision {
	return Decision{Reason: fmt.Sprintf(format, a...), Tokens: []Token{}}
}

// HashesEqual reports whether two script hash sets are identical (same files, same content). An empty set never
// counts as equal, so scripts that could not be read do not pass as "the same" (untested).
func HashesEqual(a, b map[string]string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// nameToken makes the admin type this server's name. Stops an action meant for the other server. Proven: gate_test.go
// TestPlannedPromote (it is asked for), store_test.go TestCheckTokens (it must match exactly).
func nameToken(server string) Token {
	return Token{Key: "name", Label: "Type this server's name to confirm", Want: server}
}

// Decide applies the DR action rules. It is pure: same facts, same answer.
func Decide(r Request, f Facts) Decision {
	// --- Checks for every action: a pair member is set, the scripts are safe. Proven: gate_test.go TestDrill ---
	if f.PairPeer == "" {
		return refuse("no pair member is set (Settings › Disaster recovery › pair member)")
	}
	if f.ScriptsProblem != "" {
		return refuse("DR scripts not usable: %s", f.ScriptsProblem)
	}
	d := Decision{Tokens: []Token{}}
	// One DR action at a time: a held lock refuses. A stale lock may belong to an action that still runs, so taking
	// it over needs a typed OVERRIDE. Proven: gate_test.go TestLockStates.
	switch f.LockState {
	case "held":
		return refuse("another DR action is running: %s", f.LockHolder)
	case "stale":
		d.Override = true
		d.Tokens = append(d.Tokens, Token{Key: "override", Label: "The lock of " + f.LockHolder + " expired but it may still be running. Type OVERRIDE to take over", Want: "OVERRIDE"})
	}
	// Stops an action while the pair member does not answer or has other script versions. Proven: gate_test.go
	// TestDrill.
	peerChecked := func() *Decision { // QA-2 + PP-2: the other pair member must answer and run the same scripts
		if !f.PeerReachable {
			x := refuse("%s is not reachable (every action except an emergency promote needs it)", f.PairPeer)
			return &x
		}
		if !HashesEqual(f.Hashes, f.PeerHashes) {
			x := refuse("the DR scripts differ between %s and %s; make them identical first", f.This, f.PairPeer)
			return &x
		}
		return nil
	}
	switch r.Action {
	case Drill:
		// --- Drill: a test of the replicated copies, on the standby only. Proven: gate_test.go TestDrill ---
		if r.Mode != "" || r.Force {
			return refuse("the drill has no options")
		}
		if f.Role != "standby" {
			return refuse("the drill runs on the standby; this server is %s", f.Role)
		}
		if x := peerChecked(); x != nil {
			return *x
		}
		d.Script, d.PeerLock = "standby-verify.sh", true
		d.Warnings = append(d.Warnings, "Docker is switched on here for the test and off again at the end; no app starts.")
	case DryRun:
		// --- Dry run: always with --dry-run, so only checks. Proven: gate_test.go TestDryRunArgs ---
		if r.Mode != "planned" && r.Mode != "emergency" || r.Force {
			return refuse("pick planned or emergency")
		}
		if f.Role != "standby" && f.Role != "fenced" {
			return refuse("only the standby can be promoted; this server is %s", f.Role)
		}
		d.Script, d.Args = "promote.sh", []string{"--" + r.Mode, "--dry-run"}
		// A planned promote needs the peer. An emergency is for a dead peer, so its lock is taken only when it
		// answers.
		if r.Mode == "planned" {
			if x := peerChecked(); x != nil {
				return *x
			}
			d.PeerLock = true
		} else if f.PeerReachable {
			d.PeerLock = true
		} else {
			d.Notes = append(d.Notes, "peer lock not taken: "+f.PairPeer+" unreachable")
		}
	case Promote:
		// --- Promote: this server takes over ---
		if r.Mode != "planned" && r.Mode != "emergency" {
			return refuse("pick planned or emergency")
		}
		if f.Role != "standby" && f.Role != "fenced" {
			return refuse("only the standby can be promoted; this server is %s", f.Role)
		}
		// Needs a recent dry run of the same mode, made with the same scripts. Stops a promote whose checks nobody
		// looked at. Proven: gate_test.go TestPlannedPromote.
		dry, ok := f.LastDry[r.Mode]
		if !ok || f.Now.Sub(dry.Finished) > DryRunWindow {
			return refuse("run the %s dry run first (it must be less than %d minutes old)", r.Mode, int(DryRunWindow.Minutes()))
		}
		if !HashesEqual(dry.Hashes, f.Hashes) {
			return refuse("the DR scripts changed since the dry run; run the dry run again")
		}
		d.Script, d.Args = "promote.sh", []string{"--" + r.Mode}
		d.Tokens = append(d.Tokens, nameToken(f.This))
		// Planned: the primary is alive, says it is primary and has the same scripts; force is never needed. Proven
		// (except the comparison with the other server's scripts): gate_test.go TestPlannedPromote.
		if r.Mode == "planned" {
			if r.Force {
				return refuse("force is never used with a planned promote")
			}
			if dry.Exit != 0 {
				return refuse("the planned dry run did not pass; see its output")
			}
			if x := peerChecked(); x != nil {
				return *x
			}
			if f.PeerRole != "primary" {
				return refuse("%s reports role %q, not primary: a planned promote needs a running primary", f.PairPeer, f.PeerRole)
			}
			d.PeerLock = true
			d.Warnings = append(d.Warnings, "If the final sync on "+f.PairPeer+" fails, its apps are already stopped: check the result before leaving.")
			break
		}
		// Emergency: the primary is thought to be dead. The danger is two running primaries (split brain), so a peer
		// that still answers as primary is refused. Proven: gate_test.go TestEmergencyPromote.
		if f.PeerReachable && f.PeerRole == "primary" {
			return refuse("%s answers and reports it is primary: use a planned promote", f.PairPeer)
		}
		// What is known about the peer must still be what the dry run saw. Proven: gate_test.go TestEmergencyPromote.
		if dry.Verdict != f.Verdict {
			return refuse("the evidence changed since the dry run (%s → %s); run the dry run again", dry.Verdict, f.Verdict)
		}
		// Force passes one refusal only: "the old primary still answers". It never passes a conflict (the BMC says
		// off, yet something answers) or another failed check. Proven: gate_test.go TestForce.
		switch {
		case dry.Exit == 0 && r.Force:
			return refuse("force is only for when the dry run refused because the old primary still answers")
		case dry.Exit == 0:
		case dry.StillAnswers && dry.Exit == 1:
			if !r.Force {
				return refuse("the dry run refused: the old primary still answers. Power it off, or use force (split-brain risk)")
			}
			if f.Verdict == VerdictConflict {
				return refuse("the BMC says off but something still answers for %s: do not force; find out what answers first", f.PairPeer)
			}
			d.Args = append(d.Args, "--force")
			d.Tokens = append(d.Tokens, Token{Key: "force", Label: "Split-brain risk: two primaries if " + f.PairPeer + " is still running. Type FORCE", Want: "FORCE"})
		default:
			return refuse("the emergency dry run did not pass; see its output")
		}
		// Not proven off: the admin has to say so in words. Proven: gate_test.go TestEmergencyPromote.
		if f.Verdict != VerdictConfirmedOff {
			d.Tokens = append(d.Tokens, Token{Key: "unconfirmed", Label: f.PairPeer + " is not confirmed off (only unreachable). Type NOT CONFIRMED to go on", Want: "NOT CONFIRMED"})
		}
		// The peer answers, but not as primary: its scripts and its lock count again (untested).
		if f.PeerReachable {
			if !HashesEqual(f.Hashes, f.PeerHashes) {
				return refuse("the DR scripts differ between %s and %s", f.This, f.PairPeer)
			}
			d.PeerLock = true
		} else {
			d.Notes = append(d.Notes, "peer lock and script check skipped: "+f.PairPeer+" unreachable (emergency)")
		}
	case Demote:
		// --- Demote: the primary steps down. Proven: gate_test.go TestDemoteCases ---
		if r.Mode != "" || r.Force {
			return refuse("demote has no options; the page picks the safe one")
		}
		if f.Role != "primary" {
			return refuse("only the primary can be demoted; this server is %s", f.Role)
		}
		d.Script = "demote.sh"
		d.Tokens = append(d.Tokens, nameToken(f.This))
		since := "unknown"
		if !f.LastReplicated.IsZero() {
			since = f.LastReplicated.Format("2006-01-02 15:04")
		}
		// The peer's role picks the arguments. The final sync goes only to a peer that says it is standby; syncing
		// over another primary would destroy its newer data.
		switch {
		case f.PeerReachable && f.PeerRole == "standby":
			if x := peerChecked(); x != nil {
				return *x
			}
			d.PeerLock = true
			d.Warnings = append(d.Warnings, "All apps and VMs here stop first. If the final sync then fails, this server stays primary with its apps stopped.")
		case f.PeerReachable && f.PeerRole == "primary":
			// both are primary (split-brain): end it here without syncing over the other primary
			d.Args, d.PeerLock = []string{"--no-final-sync"}, true
			d.Tokens = append(d.Tokens, Token{Key: "nosync", Label: "Both servers are primary. Changes here since " + since + " stay only on this server. Type NO SYNC", Want: "NO SYNC"})
		case !f.PeerReachable:
			d.Args = []string{"--no-final-sync"}
			d.Notes = append(d.Notes, "peer lock and script check skipped: "+f.PairPeer+" unreachable")
			d.Tokens = append(d.Tokens, Token{Key: "nosync", Label: f.PairPeer + " is unreachable: no final sync. Changes here since " + since + " stay only on this server. Type NO SYNC", Want: "NO SYNC"})
		default:
			return refuse("%s reports role %q; demote needs it to be the standby", f.PairPeer, f.PeerRole)
		}
	default:
		return refuse("unknown action")
	}
	d.Allowed = true
	// The page asks for the server's name first, whatever order the rules added the tokens in.
	sort.SliceStable(d.Tokens, func(i, j int) bool { return d.Tokens[i].Key == "name" && d.Tokens[j].Key != "name" })
	return d
}
