// Tests for the schedule takeover: what is read from the old cron file, what is refused, and that the new lines keep the
// same times, scripts and after-success commands. Text only; nothing is run.

package sched

import (
	"strings"
	"testing"
)

const dir = "/mnt/tank/projects/standby"

// original has the shape of a real DR cron file: four jobs, each with an after-success command.
const original = `# Warm standby (scripts exit unless this server's role fits)
*/15 * * * * /mnt/tank/projects/standby/replicate.sh frequent > /dev/null 2>&1 && /mnt/tank/projects/uptime-kuma/push.sh repl-frequent
45 1 * * * /mnt/tank/projects/standby/replicate.sh nightly > /dev/null 2>&1 && /mnt/tank/projects/uptime-kuma/push.sh repl-nightly
5 * * * * /mnt/tank/projects/standby/sync-config.sh > /dev/null 2>&1 && /mnt/tank/projects/uptime-kuma/push.sh sync-config
0 7 * * * /mnt/tank/projects/standby/standby-check.sh > /dev/null 2>&1 && /mnt/tank/projects/uptime-kuma/push.sh standby-check
`

func TestParseOriginalRealShape(t *testing.T) {
	lines, comments, unknown := ParseOriginal(original, dir)
	if len(unknown) != 0 || len(lines) != 4 || len(comments) != 1 {
		t.Fatalf("lines %v comments %v unknown %v", lines, comments, unknown)
	}
	want := []Line{
		{"*/15 * * * *", "frequent", "/mnt/tank/projects/uptime-kuma/push.sh repl-frequent"},
		{"45 1 * * *", "nightly", "/mnt/tank/projects/uptime-kuma/push.sh repl-nightly"},
		{"5 * * * *", "sync", "/mnt/tank/projects/uptime-kuma/push.sh sync-config"},
		{"0 7 * * *", "check", "/mnt/tank/projects/uptime-kuma/push.sh standby-check"},
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("line %d = %+v, want %+v", i, lines[i], w)
		}
	}
}

func TestParseOriginalRefusesUnknown(t *testing.T) {
	for _, bad := range []string{
		"*/15 * * * * /tmp/evil/replicate.sh frequent",                                                                                // other directory
		"*/15 * * * * /mnt/tank/projects/standby/promote.sh --planned",                                                                // not a scheduled job
		"*/15 * * * * /mnt/tank/projects/standby/replicate.sh hourly",                                                                 // unknown args
		"*/15 * * * * /mnt/tank/projects/standby/replicate.sh frequent; rm -rf /",                                                     // extra command
		"5 * * * * /mnt/tank/projects/standby/sync-config.sh && date +%s",                                                             // % is special in cron
		"*/15 * * * * /mnt/tank/projects/standby/replicate.sh frequent\n*/5 * * * * /mnt/tank/projects/standby/replicate.sh frequent", // duplicate
	} {
		if _, _, unknown := ParseOriginal(bad, dir); len(unknown) == 0 {
			t.Errorf("accepted: %q", bad)
		}
	}
}

// Render, then read back: the same jobs, and the exact cron line with its fallback to the plain script.
func TestRenderRoundTrip(t *testing.T) {
	lines, comments, _ := ParseOriginal(original, dir)
	out := Render(lines, comments, dir)
	if !IsManaged(out) || IsManaged(original) {
		t.Fatal("marker")
	}
	var got []Line
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "#") || l == "" {
			continue
		}
		spec, job, after, ok := ParseManagedLine(l)
		if !ok {
			t.Fatalf("managed line not parsed: %q", l)
		}
		got = append(got, Line{spec, job, after})
		if strings.Contains(l, "%") {
			t.Errorf("%% in cron line: %q", l)
		}
	}
	if len(got) != len(lines) {
		t.Fatalf("got %d lines", len(got))
	}
	for i := range lines {
		if got[i] != lines[i] {
			t.Errorf("round trip %d: %+v != %+v", i, got[i], lines[i])
		}
	}
	// fallback runs the same script + args as before, and nothing twice
	want := `*/15 * * * * U=/usr/local/sbin/guardian; r=70; [ -x $U ] && { $U run frequent > /dev/null 2>&1; r=$?; }; [ $r = 70 ] && { /mnt/tank/projects/standby/replicate.sh frequent > /dev/null 2>&1; r=$?; }; [ $r = 0 ] && /mnt/tank/projects/uptime-kuma/push.sh repl-frequent`
	if !strings.Contains(out, want+"\n") {
		t.Errorf("rendered line differs:\n%s", out)
	}
}

func TestParseManagedLineRejectsUnknownJob(t *testing.T) {
	l := "* * * * * U=/usr/local/sbin/guardian; r=70; [ -x $U ] && { $U run promote > /dev/null 2>&1; r=$?; }; [ $r = 70 ] && { x; r=$?; }; [ $r = 0 ]"
	if _, _, _, ok := ParseManagedLine(l); ok {
		t.Error("unknown job accepted")
	}
	if _, job, _, ok := ParseManagedLine(strings.Replace(l, "run promote", "run check", 1)); !ok || job != "check" {
		t.Error("known job not parsed")
	}
}

// A schedule written by an older build under another name (its marker and binary path differ) is never taken over:
// switching on refuses it as unknown lines, so two builds can never both run the DR jobs. The old build's lines still
// run the plain scripts by themselves (exit 70 path) until its own removal restores the original file.
func TestOlderBuildScheduleIsRefused(t *testing.T) {
	old := "# Managed by an older build (DR schedule, Phase B).\n" +
		"*/15 * * * * U=/usr/local/sbin/olderbuild; r=70; [ -x $U ] && { $U run frequent > /dev/null 2>&1; r=$?; }; [ $r = 70 ] && { /mnt/tank/dr/replicate.sh frequent > /dev/null 2>&1; r=$?; }; [ $r = 0 ]\n"
	if IsManaged(old) {
		t.Fatal("older build's file seen as ours")
	}
	lines, _, unknown := ParseOriginal(old, "/mnt/tank/dr")
	if len(unknown) == 0 || len(lines) != 0 {
		t.Fatalf("older build's lines accepted: lines=%v unknown=%v", lines, unknown)
	}
}
