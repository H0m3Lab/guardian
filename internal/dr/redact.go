// redact.go: hides secrets in DR script output and limits how much of that output is kept.
// Used by the DR runner (cmd/guardian/drrun.go) and the scheduled jobs (schedrun.go). Reads the apps' .env files
// (secret values, kept in memory only). Untrusted: every line of script output.

// Package dr holds Guardian's DR actions (M3a): which action may run and how it is confirmed, the output filter,
// the action history and the script checks. It runs the existing DR scripts unchanged; it never rewrites them.
package dr

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// --- Hiding secrets: known values first, then by shape ---

// Redactor removes credential-shaped text from a line of action output before it is stored or shown anywhere. The DR
// drill prints container logs and command errors, which can carry passwords.
type Redactor struct {
	known []string // exact secret values (e.g. from the apps' .env files), longest first
	inPEM bool
}

// Shapes of secrets whose value is not known. How much of the line goes with the value: see hideKV.
// Proven: redact_test.go TestRedactorHidesCredentialShapes, TestRedactorJSONAndPush, TestPWDKeysAreHidden.
var (
	// KEY= / KEY: where the key looks secret
	kvRE = regexp.MustCompile(`(?i)\b([A-Z0-9_.-]*(PASS|PASSWD|PASSWORD|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|DSN|CREDENTIAL)[A-Z0-9_.-]*)(\s*[=:]\s*)`)
	// a key that IS a secret by name ("db_password"), not one that only contains such a word ("passbolt")
	secretKeyRE = regexp.MustCompile(`(?i)(PASS|PASSWD|PASSWORD|PWD|SECRET|TOKEN|KEY|DSN|CREDENTIALS?)$`)
	// a value in quotes, with anything glued to it
	quotedRE = regexp.MustCompile(`^("(\\.|[^"\\])*"|'[^']*')\S*`)
	// -p<password> / -p "<password>" / --password=<x> on command lines (mysql style)
	dashPRE = regexp.MustCompile(`(\s-p)("[^"]*"|'[^']*'|\S+)`)
	pwFlag  = regexp.MustCompile(`(?i)(--password[= ])("[^"]*"|'[^']*'|\S+)`)
	// scheme://user:password@host
	urlRE = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)([^\s/]+)(@)`)
	// Authorization: Bearer xxx / Basic xxx, and bare "Bearer xxx"
	authRE = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*|bearer\s+|basic\s+)([A-Za-z0-9._~+/=-]{8,})`)
	// JSON: "db_password": "x" (team review 2026-12-09)
	jsonRE = regexp.MustCompile(`(?i)("[^"]*(pass|pwd|secret|token|api_?key|private_?key|access_?key|credential)[^"]*"\s*:\s*)"(\\.|[^"\\])*"`)
	// Uptime Kuma push URLs carry their token in the path: /api/push/<token>
	pushRE = regexp.MustCompile(`(/api/push/)[A-Za-z0-9_-]+`)
)

const mask = "***"

// NewRedactor builds a redactor that also hides the given exact values (values shorter than 6 characters are ignored:
// too likely to hide ordinary words).
func NewRedactor(known []string) *Redactor {
	seen := map[string]bool{}
	var k []string
	for _, v := range known {
		v = strings.TrimSpace(v)
		if len(v) >= 6 && !seen[v] {
			seen[v] = true
			k = append(k, v)
		}
	}
	sort.Slice(k, func(i, j int) bool { return len(k[i]) > len(k[j]) })
	return &Redactor{known: k}
}

// Line returns line with secrets replaced by ***. PEM blocks are hidden whole, across lines. Proven: redact_test.go
// TestRedactorPEM.
// It remembers an open PEM block, so one Redactor must get the lines of one output in order. A block without an END
// line hides everything after it.
func (r *Redactor) Line(line string) string {
	if strings.Contains(line, "-----BEGIN") && strings.Contains(line, "PRIVATE KEY") || strings.Contains(line, "-----BEGIN CERTIFICATE") {
		r.inPEM = !strings.Contains(line, "-----END")
		return "[PEM block hidden]"
	}
	if r.inPEM {
		if strings.Contains(line, "-----END") {
			r.inPEM = false
		}
		return ""
	}
	// Exact values first, longest first: they are found in the middle of ordinary text too.
	for _, v := range r.known {
		line = strings.ReplaceAll(line, v, mask)
	}
	line = urlRE.ReplaceAllString(line, "${1}"+mask+"${3}")
	line = hideKV(line)
	line = pwFlag.ReplaceAllString(line, "${1}"+mask)
	line = dashPRE.ReplaceAllStringFunc(line, func(m string) string {
		v := dashPRE.FindStringSubmatch(m)[2]
		if strings.HasPrefix(v, "$") || strings.HasPrefix(v, `"$`) { // a variable name, not a value
			return m
		}
		return " -p" + mask
	})
	line = authRE.ReplaceAllString(line, "${1}"+mask)
	line = jsonRE.ReplaceAllString(line, "${1}\""+mask+"\"")
	line = pushRE.ReplaceAllString(line, "${1}"+mask)
	return line
}

// hideKV hides the value after every secret-looking key. An unquoted value has no clear end (a passphrase holds spaces,
// commas, anything), so the rest of the line goes with it: rather too much hidden than half a password shown. Only after a
// colon behind a word that merely contains such a word ("passbolt: image missing") just the next word goes, because that
// is ordinary text. Proven: redact_test.go TestUnquotedSecretIsHiddenWhole.
func hideKV(line string) string {
	var b strings.Builder
	for {
		m := kvRE.FindStringSubmatchIndex(line)
		if m == nil || m[1] == len(line) { // no key, or a key without a value
			break
		}
		key, sep, rest := line[m[2]:m[3]], line[m[6]:m[7]], line[m[1]:]
		n := len(rest)
		if q := quotedRE.FindString(rest); q != "" {
			n = len(q)
		} else if !strings.Contains(sep, "=") && !secretKeyRE.MatchString(key) {
			if i := strings.IndexAny(rest, " \t"); i >= 0 {
				n = i
			}
		}
		b.WriteString(line[:m[1]] + mask)
		line = rest[n:]
	}
	return b.String() + line
}

// EnvSecrets reads the values of secret-looking keys from every .env file one level below each dir
// (e.g. /mnt/<pool>/projects/<app>/.env). Values are only kept in memory for the redactor, never stored.
// A file that cannot be read is skipped; its values are then hidden by shape only. Proven (which keys count):
// redact_test.go TestEnvSecrets.
func EnvSecrets(dirs []string) []string {
	var out []string
	keyRE := regexp.MustCompile(`(?i)(PASS|PWD|SECRET|TOKEN|KEY|DSN|CREDENTIAL)`)
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(d, "*", ".env"))
		for _, f := range files {
			fh, err := os.Open(f)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(fh)
			for sc.Scan() {
				l := strings.TrimSpace(sc.Text())
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				k, v, ok := strings.Cut(l, "=")
				if !ok || !keyRE.MatchString(k) {
					continue
				}
				v = strings.TrimSpace(v)
				out = append(out, strings.Trim(v, `"'`))
				if i := strings.Index(v, " #"); i > 0 { // a comment behind it: the value alone is what the output shows
					out = append(out, strings.Trim(strings.TrimSpace(v[:i]), `"'`))
				}
			}
			fh.Close()
		}
	}
	return out
}

// --- Whole lines only ---

// MaxLine is the longest line that is shown. A longer one is replaced by a note: cut into pieces, a secret at a cut would
// pass the filter in two halves.
const MaxLine = 1 << 20

// LineWriter collects what is written to it and gives Emit one whole line at a time, without its line break. It never
// holds more than MaxLine bytes. A lone carriage return (a progress display) ends a line too, so it can be followed while it
// runs. Proven: lines_test.go TestLineWriterNeverCutsALine, TestLineWriterFollowsProgress.
type LineWriter struct {
	Emit func(string)
	buf  []byte
	over bool // this line is too long: drop it up to its end
	cr   bool // the last byte was a carriage return: a line feed right behind it belongs to the same line end
}

func (w *LineWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if w.cr && p[0] == '\n' {
			w.cr, p = false, p[1:]
			continue
		}
		w.cr = false
		i := bytes.IndexAny(p, "\r\n")
		part := p
		if i >= 0 {
			part = p[:i]
		}
		if w.over || len(w.buf)+len(part) > MaxLine {
			w.over, w.buf = true, nil
		} else {
			w.buf = append(w.buf, part...)
		}
		if i < 0 {
			break
		}
		w.end()
		w.cr = p[i] == '\r'
		p = p[i+1:]
	}
	return n, nil
}

// Flush gives out a last line that has no line break.
func (w *LineWriter) Flush() {
	if w.over || len(w.buf) > 0 {
		w.end()
	}
}

func (w *LineWriter) end() {
	if w.over {
		w.Emit("[a line of more than 1 MiB is left out]")
	} else {
		w.Emit(string(w.buf))
	}
	w.over, w.buf = false, w.buf[:0]
}

// --- Keeping the start and the end of a long output ---

// Capped keeps the first head bytes and the last tail bytes of a stream of lines (SRE-3: 64 KB + 192 KB).
type Capped struct {
	Head, Tail int
	head       strings.Builder
	tail       []string
	tailLen    int
	Dropped    int // lines dropped between head and tail
}

// Add keeps a line in the head until that is full, then in the tail, where the oldest lines drop out. Not safe for
// two goroutines at once (the runner holds a mutex). Proven: redact_test.go TestCapped.
func (c *Capped) Add(line string) {
	if c.head.Len()+len(line)+1 <= c.Head && len(c.tail) == 0 && c.Dropped == 0 {
		c.head.WriteString(line)
		c.head.WriteByte('\n')
		return
	}
	c.tail = append(c.tail, line)
	c.tailLen += len(line) + 1
	for c.tailLen > c.Tail && len(c.tail) > 0 {
		c.tailLen -= len(c.tail[0]) + 1
		c.tail = c.tail[1:]
		c.Dropped++
	}
}

// String returns the kept text, with a note where lines were left out.
func (c *Capped) String() string {
	var b strings.Builder
	b.WriteString(c.head.String())
	if c.Dropped > 0 {
		b.WriteString("[... " + itoa(c.Dropped) + " lines left out ...]\n")
	}
	for _, l := range c.tail {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

// LastLines returns up to n of the most recent lines.
func (c *Capped) LastLines(n int) []string {
	all := strings.Split(strings.TrimRight(c.String(), "\n"), "\n")
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}

// itoa writes a number that is not negative.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}
