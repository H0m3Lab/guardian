// parse.go: reads the DR scripts' text files: settings, cron schedule and the standby-check log.
// Called by facts.go and by cmd/guardian (settings, app folders, log tails). It only parses text; no shell ever runs
// it. Untrusted: everything in those files.

// Package drobs is the read-only replication/DR observer (M2, Phase A). It reads what the existing DR scripts
// leave behind — role files, their settings, the cron schedule, state files, logs — and ZFS/zpool facts through
// `list`/`get` only. It never writes, never runs a DR script, and never changes a schedule.
package drobs

import (
	"bufio"
	"errors"
	"fmt"
	"github.com/H0m3Lab/guardian/internal/sched"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// --- Script settings: plain assignments, never executed ---

// LibVars are the settings the observer needs from the scripts' shared lib. Only simple assignments are used;
// anything computed (command substitution, functions) is reported as not parsed, never guessed.
var LibVars = []string{"POOL", "FREQ_DS", "NIGHT_DS", "SERVICE_IP", "LANIF", "OUT", "STATE", "LOGDIR", "SB", "HL"}

// ValidPool: a ZFS pool name that is safe in a path and as a command argument.
func ValidPool(p string) bool { return zfsNameRe.MatchString(p) && !strings.Contains(p, "..") }

// ProjectDirs is the folder of the Compose apps (PROJECTS in dr.conf, default <pool>/projects): their .env secrets are
// hidden in DR output.
func ProjectDirs(v map[string]string) []string {
	if p := v["PROJECTS"]; p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p {
		return []string{p}
	}
	if ValidPool(v["POOL"]) {
		return []string{"/mnt/" + v["POOL"] + "/projects"}
	}
	return []string{}
}

var assignRe = regexp.MustCompile(`^([A-Z_][A-Z0-9_]*)=(.*)$`)

// ParseLib reads `VAR=value` lines. $VAR / ${VAR} references to variables already parsed are expanded.
// Names outside LibVars are dropped, so a password in the same file never reaches peers or the page. Proven:
// drobs_test.go TestLibSecretsNeverLeaveTheServer.
func ParseLib(text string) (vars map[string]string, unparsed []string) {
	vars = map[string]string{}
	want := map[string]bool{}
	for _, v := range LibVars {
		want[v] = true
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		m := assignRe.FindStringSubmatch(line)
		if m == nil || !want[m[1]] {
			continue
		}
		val, ok := shellValue(m[2], vars)
		if !ok {
			unparsed = append(unparsed, m[1])
			delete(vars, m[1])
			continue
		}
		vars[m[1]] = val
	}
	for _, v := range LibVars {
		if _, ok := vars[v]; !ok && !contains(unparsed, v) {
			unparsed = append(unparsed, v)
		}
	}
	return vars, unparsed
}

// shellValue handles: plain words, "double quoted" with $VAR expansion, 'single quoted', and a trailing # comment.
// false means it is not a plain value: command substitution, an unknown variable, a second word or a shell operator.
// Proven: drobs_test.go TestParseLibSimpleAssignmentsOnly.
func shellValue(s string, vars map[string]string) (string, bool) {
	var b strings.Builder
	inD, inS := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inS:
			if c == '\'' {
				inS = false
			} else {
				b.WriteByte(c)
			}
		case c == '\'' && !inD:
			inS = true
		case c == '"':
			inD = !inD
		case c == '`' || (c == '$' && i+1 < len(s) && s[i+1] == '('):
			return "", false
		case c == '$':
			j := i + 1
			brace := j < len(s) && s[j] == '{'
			if brace {
				j++
			}
			k := j
			for k < len(s) && (s[k] == '_' || s[k] >= 'A' && s[k] <= 'Z' || s[k] >= '0' && s[k] <= '9' || s[k] >= 'a' && s[k] <= 'z') {
				k++
			}
			name := s[j:k]
			if brace {
				if k >= len(s) || s[k] != '}' {
					return "", false
				}
				k++
			}
			v, ok := vars[name]
			if !ok || name == "" {
				return "", false
			}
			b.WriteString(v)
			i = k - 1
		case !inD && (c == ' ' || c == '\t'):
			rest := strings.TrimSpace(s[i:])
			if rest == "" || strings.HasPrefix(rest, "#") {
				return b.String(), !inD && !inS
			}
			return "", false // "A=x cmd" or similar: not a plain assignment
		case !inD && c == '#' && b.Len() == 0:
			return "", true
		case !inD && (c == ';' || c == '|' || c == '&' || c == '<' || c == '>'):
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	if inD || inS {
		return "", false
	}
	return b.String(), true
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// --- DR schedule: cron lines ---

// CronJob is one line of the DR schedule file.
type CronJob struct {
	Spec    string `json:"spec"`              // "*/15 * * * *"
	Script  string `json:"script"`            // replicate.sh
	Args    string `json:"args,omitempty"`    // frequent
	Command string `json:"command"`           // full command (display only)
	Error   string `json:"error,omitempty"`   // schedule not understood
	Managed string `json:"managed,omitempty"` // Phase B: run through `guardian run <job>`
	sched   *schedule
}

// Next run after t (zero when the spec is not understood or nothing runs within 8 days).
func (j CronJob) Next(t time.Time) time.Time {
	if j.sched == nil {
		return time.Time{}
	}
	return j.sched.next(t)
}

// Prev run at or before t (zero when unknown or more than 8 days back).
func (j CronJob) Prev(t time.Time) time.Time {
	if j.sched == nil {
		return time.Time{}
	}
	return j.sched.prev(t)
}

// ParseCron reads a crontab-style file (5 fields + command; comments and blank lines skipped).
// Proven: drobs_test.go TestCronParseNextPrev.
func ParseCron(text string) []CronJob {
	var jobs []CronJob
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		j := CronJob{Spec: strings.Join(f[:5], " "), Command: strings.Join(f[5:], " ")}
		s, err := parseSchedule(f[:5])
		if err != nil {
			j.Error = err.Error()
		} else {
			j.sched = s
		}
		// Phase B (Guardian runs the schedule): the job name maps to the same script + args
		if _, job, _, ok := sched.ParseManagedLine(line); ok {
			sj, _ := sched.Lookup(job)
			j.Script, j.Args, j.Managed = sj.Script, strings.Join(sj.Args, " "), job
			jobs = append(jobs, j)
			continue
		}
		// the command is "<path>/<script>.sh <args> > /dev/null 2>&1 && <after-success>"
		cmd := f[5:]
		j.Script = cmd[0][strings.LastIndex(cmd[0], "/")+1:]
		var args []string
		for _, a := range cmd[1:] {
			if strings.ContainsAny(a, "><&|;") {
				break
			}
			args = append(args, a)
		}
		j.Args = strings.Join(args, " ")
		jobs = append(jobs, j)
	}
	return jobs
}

// schedule holds the allowed values of the five cron fields. domStar and dowStar: that field is a plain "*".
type schedule struct {
	min, hour, dom, mon, dow [61]bool
	domStar, dowStar         bool
}

// parseSchedule reads the five time fields of a cron line; one bad field makes the whole line an error.
func parseSchedule(f []string) (*schedule, error) {
	s := &schedule{}
	sets := []struct {
		arr    *[61]bool
		lo, hi int
	}{{&s.min, 0, 59}, {&s.hour, 0, 23}, {&s.dom, 1, 31}, {&s.mon, 1, 12}, {&s.dow, 0, 7}}
	for i, field := range f {
		if err := parseField(field, sets[i].arr, sets[i].lo, sets[i].hi); err != nil {
			return nil, fmt.Errorf("cron field %q: %v", field, err)
		}
	}
	// Both 0 and 7 mean Sunday.
	if s.dow[7] {
		s.dow[0] = true
	}
	s.domStar, s.dowStar = f[2] == "*", f[4] == "*"
	return s, nil
}

// parseField marks the values of one field: "*", a number, a range or a comma list, each with an optional /step.
func parseField(field string, arr *[61]bool, lo, hi int) error {
	for _, part := range strings.Split(field, ",") {
		step := 1
		if a, b, ok := strings.Cut(part, "/"); ok {
			n, err := strconv.Atoi(b)
			if err != nil || n < 1 {
				return fmt.Errorf("bad step")
			}
			step, part = n, a
		}
		from, to := lo, hi
		switch {
		case part == "*":
		case strings.Contains(part, "-"):
			a, b, _ := strings.Cut(part, "-")
			x, e1 := strconv.Atoi(a)
			y, e2 := strconv.Atoi(b)
			if e1 != nil || e2 != nil || x > y {
				return fmt.Errorf("bad range")
			}
			from, to = x, y
		default:
			x, err := strconv.Atoi(part)
			if err != nil {
				return fmt.Errorf("not a number")
			}
			from, to = x, x
			if step > 1 {
				to = hi
			}
		}
		if from < lo || to > hi {
			return fmt.Errorf("out of range")
		}
		for v := from; v <= to; v += step {
			arr[v] = true
		}
	}
	return nil
}

// match reports whether a cron line runs in the minute t.
func (s *schedule) match(t time.Time) bool {
	if !s.min[t.Minute()] || !s.hour[t.Hour()] || !s.mon[int(t.Month())] {
		return false
	}
	d, w := s.dom[t.Day()], s.dow[int(t.Weekday())]
	switch {
	case s.domStar && s.dowStar:
		return true
	case s.domStar:
		return w
	case s.dowStar:
		return d
	}
	return d || w // cron: either matches when both are restricted
}

// next looks ahead minute by minute, at most 8 days, so a date that never comes ends the search. Proven:
// drobs_test.go TestCronParseNextPrev.
func (s *schedule) next(t time.Time) time.Time {
	c := t.Truncate(time.Minute).Add(time.Minute)
	for i := 0; i < 8*24*60; i++ {
		if s.match(c) {
			return c
		}
		c = c.Add(time.Minute)
	}
	return time.Time{}
}

// prev looks back in the same way, starting with the minute of t itself.
func (s *schedule) prev(t time.Time) time.Time {
	c := t.Truncate(time.Minute)
	for i := 0; i < 8*24*60; i++ {
		if s.match(c) {
			return c
		}
		c = c.Add(-time.Minute)
	}
	return time.Time{}
}

// --- standby-check.sh log ---

// CheckResult is the last run of standby-check.sh as its log shows it.
type CheckResult struct {
	At       time.Time `json:"at"`
	Role     string    `json:"role,omitempty"`
	Problems []string  `json:"problems"`
	OK       int       `json:"ok"`
	Complete bool      `json:"complete"` // the run's closing "===" line was found
}

var checkHead = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) === standby-check on (\S+), role (\S+)`)

// ParseCheckLog finds the last complete-or-running standby-check run in a log tail.
// nil when there is none. Proven: drobs_test.go TestParseCheckLogTakesLastRun.
func ParseCheckLog(text string, loc *time.Location) *CheckResult {
	lines := strings.Split(text, "\n")
	start := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if checkHead.MatchString(lines[i]) {
			start = i
			break
		}
	}
	if start < 0 {
		return nil
	}
	m := checkHead.FindStringSubmatch(lines[start])
	at, _ := time.ParseInLocation("2006-01-02 15:04:05", m[1], loc)
	r := &CheckResult{At: at, Role: m[3], Problems: []string{}}
	for _, l := range lines[start+1:] {
		// Skip the date, the time and a space (20 characters) in front of each message.
		if len(l) < 20 {
			continue
		}
		body := l[20:]
		switch {
		case strings.HasPrefix(body, "PROBLEM: "):
			r.Problems = append(r.Problems, strings.TrimPrefix(body, "PROBLEM: "))
		case strings.HasPrefix(body, "ok: "):
			r.OK++
		case strings.HasPrefix(body, "=== "):
			r.Complete = true
		}
	}
	return r
}

// ReadTail returns up to max bytes from the end of a file (open, read, close: never held open).
func ReadTail(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	off := fi.Size() - max
	if off < 0 {
		off = 0
	}
	b := make([]byte, fi.Size()-off)
	if _, err := f.ReadAt(b, off); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return string(b), nil
}

// --- Settings from dr.conf (generic DR scripts) ---------------------------------------------------------------------
// The generic DR scripts keep their settings in <dr dir>/dr.conf (KEY="value" lines) instead of standby-lib.sh. The
// observer reads the same file with the same allowlist (only LibVars and PROJECTS leave this function, so a secret in
// dr.conf never reaches peers or the UI) and fills in the defaults the scripts use. Proven: conf_test.go
// TestLibFromConfDefaultsAndAllowlist.

// projectsRe finds the optional PROJECTS setting, an absolute path.
var projectsRe = regexp.MustCompile(`(?m)^PROJECTS="?(/[A-Za-z0-9_./-]+)"?\s*(?:#.*)?$`)

// LibFromConf returns the same variables ParseLib gives for standby-lib.sh, read from dr.conf.
// Proven: conf_test.go TestLibFromConfDefaultsAndAllowlist, TestLibFromConfStateNotFromFile.
func LibFromConf(conf, scriptsDir, drDir string) (vars map[string]string, unparsed []string) {
	vars, bad := ParseLib(conf)
	if m := projectsRe.FindStringSubmatch(conf); m != nil { // optional, so not one of the LibVars that must be there
		vars["PROJECTS"] = m[1]
	}
	// A setting that is in the file but could not be read stays "not parsed": with the default instead, the observer would
	// look at another folder, or at fewer datasets, than the scripts use. Proven: conf_test.go TestBadSettingIsNotTheDefault.
	broken := func(k string) bool {
		_, ok := vars[k]
		return !ok && contains(bad, k) && regexp.MustCompile(`(?m)^\s*`+k+`=`).MatchString(conf)
	}
	pool := vars["POOL"]
	def := func(k, v string) {
		if vars[k] == "" && v != "" && !broken(k) {
			vars[k] = v
		}
	}
	if pool != "" {
		def("OUT", "/mnt/"+pool+"/backups/standby")
		def("LOGDIR", "/mnt/"+pool+"/backups/logs")
	}
	if vars["OUT"] != "" {
		vars["STATE"] = vars["OUT"] + "/state" // fixed in the scripts, never read from the file
	}
	vars["SB"], vars["HL"] = scriptsDir, drDir
	if _, ok := vars["NIGHT_DS"]; !ok && !broken("NIGHT_DS") {
		vars["NIGHT_DS"] = "" // optional in dr.conf
	}
	for _, v := range LibVars {
		if _, ok := vars[v]; !ok {
			unparsed = append(unparsed, v)
		}
	}
	return vars, unparsed
}

// ReadLib returns the DR script settings: dr.conf in the DR folder when it exists (generic scripts), otherwise the
// assignments in standby-lib.sh (older script sets). src names the file that was used.
// Proven: conf_test.go TestReadLibPrefersConfThenLib.
func ReadLib(root, scriptsDir, drDir string) (vars map[string]string, unparsed []string, src string, err error) {
	if b, e := os.ReadFile(filepath.Join(root, drDir, "dr.conf")); e == nil && drDir != "" {
		v, u := LibFromConf(string(b), scriptsDir, drDir)
		return v, u, "dr.conf", nil
	}
	b, e := os.ReadFile(filepath.Join(root, scriptsDir, "standby-lib.sh"))
	if e != nil {
		return map[string]string{}, nil, "", e
	}
	v, u := ParseLib(string(b))
	return v, u, "standby-lib.sh", nil
}
