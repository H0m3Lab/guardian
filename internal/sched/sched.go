// Package sched holds the DR schedule takeover (M3b, "Phase B"): the fixed list of scheduled DR jobs, and the
// conversion of the existing cron file into one whose lines run the same scripts through `guardian run <job>`
// (and back). It never executes anything; callers write files and run update_cron.
//
// Used by `guardian run` and the schedule switch (cmd/guardian schedrun.go, schedule.go). Untrusted input: the cron file's
// text, because its lines run as root.
package sched

import (
	"fmt"
	"regexp"
	"strings"
)

// --- The fixed job list ---

// Job is one scheduled DR job. Names are the only thing that travels in the cron line; script + args come from here.
type Job struct {
	Name   string
	Script string
	Args   []string
}

// Jobs is the fixed list (same scripts and args as the original cron file).
var Jobs = []Job{
	{"frequent", "replicate.sh", []string{"frequent"}},
	{"nightly", "replicate.sh", []string{"nightly"}},
	{"sync", "sync-config.sh", nil},
	{"check", "standby-check.sh", nil},
}

// Lookup returns the job with this name.
func Lookup(name string) (Job, bool) {
	for _, j := range Jobs {
		if j.Name == name {
			return j, true
		}
	}
	return Job{}, false
}

// byScript finds the job by its script and exact arguments.
func byScript(script, args string) (Job, bool) {
	for _, j := range Jobs {
		if j.Script == script && strings.Join(j.Args, " ") == args {
			return j, true
		}
	}
	return Job{}, false
}

// --- Constants shared with the cron line ---

// Bin is where the plugin installs the binary; the managed line falls back to the plain script when it is missing.
const Bin = "/usr/local/sbin/guardian"

// ExitCannotRun is what `guardian run` returns when it could not start the job; the cron line then runs the plain
// script itself (DR must never stop because Guardian is broken).
const ExitCannotRun = 70

// Marker is the first line of a managed file.
const Marker = "# Managed by Guardian (DR schedule, Phase B)."

// --- Reading cron lines ---

// Line is one schedule entry.
type Line struct {
	Spec  string // the 5 cron fields
	Job   string
	After string // after-success command, verbatim ("" = none)
}

var (
	specRe  = `((?:\S+\s+){4}\S+)\s+`
	afterRe = `(?:\s*&&\s*(.+))?`
	// a managed line: <spec> U=<bin>; r=70; [ -x $U ] && { $U run <job> ...; r=$?; }; [ $r = 70 ] && { <script> ...; }; [ $r = 0 ] [&& after]
	managedRe = regexp.MustCompile(`^` + specRe + `U=` + regexp.QuoteMeta(Bin) + `; r=70; \[ -x \$U \] && \{ \$U run ([a-z]+) > /dev/null 2>&1; r=\$\?; \}; \[ \$r = 70 \] && \{ [^{}]*; r=\$\?; \}; \[ \$r = 0 \]` + afterRe + `$`)
)

// IsManaged tells whether the file text was written by Render.
func IsManaged(text string) bool { return strings.HasPrefix(strings.TrimLeft(text, "\n"), Marker) }

// ParseOriginal reads the existing (unmanaged) cron file. Every non-comment line must be one of the known jobs run from
// scriptsDir, optionally followed by "> /dev/null 2>&1" and "&& <after-success>"; anything else is listed in unknown
// (the takeover is then refused). Comments are returned so Render can keep them.
// Stops a line with another folder, script, argument or extra command from being taken over as a DR job.
// Proven: sched_test.go TestParseOriginalRefusesUnknown. The after-success command is kept word for word and not
// judged: it already ran as root before.
func ParseOriginal(text, scriptsDir string) (lines []Line, comments []string, unknown []string) {
	dir := strings.TrimRight(scriptsDir, "/")
	re := regexp.MustCompile(`^` + specRe + regexp.QuoteMeta(dir) + `/([a-z-]+\.sh)((?:\s+[a-z]+)?)(?:\s*>\s*/dev/null\s+2>&1)?` + afterRe + `$`)
	seen := map[string]bool{}
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "#") {
			comments = append(comments, l)
			continue
		}
		m := re.FindStringSubmatch(l)
		if m == nil {
			unknown = append(unknown, l)
			continue
		}
		// the same job twice would run it twice; "%" ends a command in cron, so it would not survive the rewrite
		j, ok := byScript(m[2], strings.TrimSpace(m[3]))
		if !ok || seen[j.Name] || strings.Contains(m[4], "%") {
			unknown = append(unknown, l)
			continue
		}
		seen[j.Name] = true
		lines = append(lines, Line{Spec: strings.Join(strings.Fields(m[1]), " "), Job: j.Name, After: strings.TrimSpace(m[4])})
	}
	return lines, comments, unknown
}

// --- Writing the managed file ---

// plain is the command as the original file had it.
func plain(j Job, dir string) string {
	return strings.TrimSpace(strings.TrimRight(dir, "/") + "/" + j.Script + " " + strings.Join(j.Args, " "))
}

// Render writes the managed file: the same schedule, each line through `guardian run`, falling back to the plain
// script when the binary is missing (so DR keeps running if the plugin is gone). The after-success command runs only
// when the job succeeded, exactly as before.
// Reading it back gives the same schedule. Proven: sched_test.go TestRenderRoundTrip.
func Render(lines []Line, comments []string, scriptsDir string) string {
	var b strings.Builder
	b.WriteString(Marker + "\n")
	b.WriteString("# The original file is kept in /boot/config/plugins/guardian/schedule-original.cron.bak; switch back on the\n")
	b.WriteString("# Guardian Disaster Recovery page (or copy it back and run update_cron).\n")
	for _, c := range comments {
		b.WriteString(c + "\n")
	}
	for _, l := range lines {
		j, _ := Lookup(l.Job)
		// exit 70 from `run` (or no binary) = Guardian could not start the job: run the plain script instead
		fmt.Fprintf(&b, "%s U=%s; r=70; [ -x $U ] && { $U run %s > /dev/null 2>&1; r=$?; }; [ $r = 70 ] && { %s > /dev/null 2>&1; r=$?; }; [ $r = 0 ]",
			l.Spec, Bin, j.Name, plain(j, scriptsDir))
		if l.After != "" {
			b.WriteString(" && " + l.After)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// --- Reading the managed file back ---

// ParseManagedLine returns the job and its after-success command of one managed line.
// A job name that is not on the list is refused. Proven: sched_test.go TestParseManagedLineRejectsUnknownJob. The plain
// script inside the line is not compared with the job.
func ParseManagedLine(l string) (spec, job, after string, ok bool) {
	m := managedRe.FindStringSubmatch(strings.TrimSpace(l))
	if m == nil {
		return "", "", "", false
	}
	if _, known := Lookup(m[2]); !known {
		return "", "", "", false
	}
	return strings.Join(strings.Fields(m[1]), " "), m[2], m[3], true
}
