// gate_test.go: tests the DR action rules (Decide in gate.go) with made-up facts about two servers, srv-a and srv-b.
// The last test reads dr-scripts/promote.sh.

package dr

import (
	"os"
	"strings"
	"testing"
	"time"
)

// --- Test facts ---

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
var hs = map[string]string{"promote.sh": "aa", "demote.sh": "bb"}

// standby is a healthy pair seen from the standby, with no dry run done yet.
func standby() Facts {
	return Facts{This: "srv-b", PairPeer: "srv-a", Role: "standby", Hashes: hs, PeerReachable: true,
		PeerRole: "primary", PeerHashes: map[string]string{"promote.sh": "aa", "demote.sh": "bb"},
		LastDry: map[string]DryRunResult{}, Verdict: VerdictAnswers, Now: t0}
}

// keys lists the tokens a decision asks for, in page order.
func keys(d Decision) string {
	var k []string
	for _, t := range d.Tokens {
		k = append(k, t.Key)
	}
	return strings.Join(k, ",")
}

// --- Drill, lock and dry run ---

// The drill needs: the standby role, a set and reachable pair member, identical and safe scripts.
func TestDrill(t *testing.T) {
	d := Decide(Request{Action: Drill}, standby())
	if !d.Allowed || d.Script != "standby-verify.sh" || !d.PeerLock || keys(d) != "" {
		t.Fatalf("%+v", d)
	}
	f := standby()
	f.Role = "primary"
	if Decide(Request{Action: Drill}, f).Allowed {
		t.Fatal("drill on primary")
	}
	f = standby()
	f.PeerReachable = false
	if Decide(Request{Action: Drill}, f).Allowed {
		t.Fatal("drill with peer unreachable")
	}
	f = standby()
	f.PeerHashes = map[string]string{"promote.sh": "XX", "demote.sh": "bb"}
	if Decide(Request{Action: Drill}, f).Allowed {
		t.Fatal("drill with different scripts")
	}
	f = standby()
	f.PairPeer = ""
	if Decide(Request{Action: Drill}, f).Allowed {
		t.Fatal("no pair member set")
	}
	f = standby()
	f.ScriptsProblem = "promote.sh is group-writable"
	if Decide(Request{Action: Drill}, f).Allowed {
		t.Fatal("bad scripts")
	}
}

// A held lock refuses; a stale one can be taken over with a typed word.
func TestLockStates(t *testing.T) {
	f := standby()
	f.LockState, f.LockHolder = "held", "srv-a (promote)"
	if Decide(Request{Action: Drill}, f).Allowed {
		t.Fatal("held lock must refuse")
	}
	f.LockState = "stale"
	d := Decide(Request{Action: Drill}, f)
	if !d.Allowed || !d.Override || keys(d) != "override" {
		t.Fatalf("stale lock needs typed override: %+v", d)
	}
}

// A dry run always gets --dry-run. Without the peer only an emergency dry run is possible.
func TestDryRunArgs(t *testing.T) {
	d := Decide(Request{Action: DryRun, Mode: "planned"}, standby())
	if !d.Allowed || strings.Join(d.Args, " ") != "--planned --dry-run" || keys(d) != "" {
		t.Fatalf("%+v", d)
	}
	f := standby()
	f.PeerReachable = false
	d = Decide(Request{Action: DryRun, Mode: "emergency"}, f)
	if !d.Allowed || d.PeerLock || len(d.Notes) == 0 {
		t.Fatalf("emergency dry run with peer down: local lock + note: %+v", d)
	}
	if Decide(Request{Action: DryRun, Mode: "planned"}, f).Allowed {
		t.Fatal("planned dry run needs the peer")
	}
	for _, r := range []Request{{Action: DryRun, Mode: "x"}, {Action: DryRun}, {Action: DryRun, Mode: "emergency", Force: true}} {
		if Decide(r, standby()).Allowed {
			t.Fatalf("bad dry run request accepted: %+v", r)
		}
	}
}

// --- Promote ---

// withDry adds one finished dry run with this mode, exit code and age.
func withDry(f Facts, mode string, exit int, still bool, age time.Duration) Facts {
	f.LastDry = map[string]DryRunResult{mode: {ID: "d1", Mode: mode, Finished: t0.Add(-age), Exit: exit, StillAnswers: still, Hashes: hs, Verdict: f.Verdict}}
	return f
}

// A planned promote needs a recent, passed dry run of the same mode, unchanged scripts and a primary peer.
func TestPlannedPromote(t *testing.T) {
	if Decide(Request{Action: Promote, Mode: "planned"}, standby()).Allowed {
		t.Fatal("promote without dry run")
	}
	f := withDry(standby(), "planned", 0, false, 20*time.Minute)
	if Decide(Request{Action: Promote, Mode: "planned"}, f).Allowed {
		t.Fatal("stale dry run (> 15 min)")
	}
	f = withDry(standby(), "planned", 0, false, 5*time.Minute)
	d := Decide(Request{Action: Promote, Mode: "planned"}, f)
	if !d.Allowed || strings.Join(d.Args, " ") != "--planned" || keys(d) != "name" || d.Tokens[0].Want != "srv-b" || !d.PeerLock {
		t.Fatalf("%+v", d)
	}
	if Decide(Request{Action: Promote, Mode: "planned", Force: true}, f).Allowed {
		t.Fatal("force with planned")
	}
	g := withDry(standby(), "emergency", 0, false, 5*time.Minute)
	if Decide(Request{Action: Promote, Mode: "planned"}, g).Allowed {
		t.Fatal("dry run of the other mode does not count")
	}
	f.Hashes = map[string]string{"promote.sh": "NEW", "demote.sh": "bb"}
	if Decide(Request{Action: Promote, Mode: "planned"}, f).Allowed {
		t.Fatal("scripts changed after the dry run")
	}
	f = withDry(standby(), "planned", 0, false, time.Minute)
	f.PeerRole = "standby"
	if Decide(Request{Action: Promote, Mode: "planned"}, f).Allowed {
		t.Fatal("planned needs a primary peer")
	}
	f = withDry(standby(), "planned", 1, false, time.Minute)
	if Decide(Request{Action: Promote, Mode: "planned"}, f).Allowed {
		t.Fatal("failed dry run")
	}
}

// emergencyFacts: the peer does not answer; verdict is what the evidence says about it.
func emergencyFacts(verdict string) Facts {
	f := standby()
	f.PeerReachable, f.PeerRole, f.PeerHashes, f.Verdict = false, "", nil, verdict
	return f
}

// How sure we are that the old primary is off decides how much has to be typed.
func TestEmergencyPromote(t *testing.T) {
	f := withDry(emergencyFacts(VerdictConfirmedOff), "emergency", 0, false, time.Minute)
	d := Decide(Request{Action: Promote, Mode: "emergency"}, f)
	if !d.Allowed || keys(d) != "name" || d.PeerLock || len(d.Notes) == 0 {
		t.Fatalf("confirmed off: name only, local lock, note: %+v", d)
	}
	f = withDry(emergencyFacts(VerdictUnknown), "emergency", 0, false, time.Minute)
	d = Decide(Request{Action: Promote, Mode: "emergency"}, f)
	if !d.Allowed || keys(d) != "name,unconfirmed" {
		t.Fatalf("unknown power state needs a second token: %+v", d)
	}
	// evidence changed since the dry run
	f.Verdict = VerdictAnswers
	if Decide(Request{Action: Promote, Mode: "emergency"}, f).Allowed {
		t.Fatal("evidence changed since dry run must refuse")
	}
	// peer link answers with role primary
	f = withDry(standby(), "emergency", 0, false, time.Minute)
	if Decide(Request{Action: Promote, Mode: "emergency"}, f).Allowed {
		t.Fatal("peer reports primary: emergency refused")
	}
}

// Force is accepted only after "still answers", never on a conflict or when it is not needed.
func TestForce(t *testing.T) {
	f := withDry(emergencyFacts(VerdictAnswers), "emergency", 1, true, time.Minute)
	if Decide(Request{Action: Promote, Mode: "emergency"}, f).Allowed {
		t.Fatal("still answers without force")
	}
	d := Decide(Request{Action: Promote, Mode: "emergency", Force: true}, f)
	if !d.Allowed || strings.Join(d.Args, " ") != "--emergency --force" || keys(d) != "name,force,unconfirmed" {
		t.Fatalf("%+v", d)
	}
	f = withDry(emergencyFacts(VerdictConflict), "emergency", 1, true, time.Minute)
	if Decide(Request{Action: Promote, Mode: "emergency", Force: true}, f).Allowed {
		t.Fatal("conflict: never force")
	}
	f = withDry(emergencyFacts(VerdictAnswers), "emergency", 1, false, time.Minute)
	if Decide(Request{Action: Promote, Mode: "emergency", Force: true}, f).Allowed {
		t.Fatal("force only when the refusal was 'still answers'")
	}
	f = withDry(emergencyFacts(VerdictUnknown), "emergency", 0, false, time.Minute)
	if Decide(Request{Action: Promote, Mode: "emergency", Force: true}, f).Allowed {
		t.Fatal("force when the dry run passed")
	}
}

// --- Demote ---

// primary is a healthy pair seen from the primary.
func primary() Facts {
	f := standby()
	f.This, f.PairPeer, f.Role, f.PeerRole = "srv-a", "srv-b", "primary", "standby"
	f.LastReplicated = t0.Add(-10 * time.Minute)
	return f
}

// Final sync to a standby; --no-final-sync when the peer is primary too or does not answer; refused otherwise.
func TestDemoteCases(t *testing.T) {
	d := Decide(Request{Action: Demote}, primary())
	if !d.Allowed || len(d.Args) != 0 || keys(d) != "name" || !d.PeerLock {
		t.Fatalf("normal demote: %+v", d)
	}
	f := primary()
	f.PeerRole = "primary"
	d = Decide(Request{Action: Demote}, f)
	if !d.Allowed || strings.Join(d.Args, " ") != "--no-final-sync" || keys(d) != "name,nosync" {
		t.Fatalf("split-brain end: %+v", d)
	}
	f = primary()
	f.PeerReachable, f.PeerHashes = false, nil
	d = Decide(Request{Action: Demote}, f)
	if !d.Allowed || strings.Join(d.Args, " ") != "--no-final-sync" || d.PeerLock || !strings.Contains(d.Tokens[1].Label, "2026-12-09 11:50") {
		t.Fatalf("peer unreachable: %+v", d)
	}
	f = primary()
	f.PeerRole = "fenced"
	if Decide(Request{Action: Demote}, f).Allowed {
		t.Fatal("peer neither standby nor primary")
	}
	if Decide(Request{Action: Demote, Force: true}, primary()).Allowed || Decide(Request{Action: Demote}, standby()).Allowed {
		t.Fatal("demote options / wrong role")
	}
}

// The frozen prefix must match what promote.sh really prints.
func TestStillAnswersPrefixMatchesScript(t *testing.T) {
	b, err := os.ReadFile("../../dr-scripts/promote.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `die "old primary still answers on:`) || !strings.Contains(string(b), `log "ABORT: $*"`) {
		t.Fatal("promote.sh wording changed: update StillAnswersPrefix")
	}
}
