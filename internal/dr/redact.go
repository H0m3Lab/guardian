// Package dr holds Guardian's DR actions (M3a): which action may run and how it is confirmed, the output filter,
// the action history and the script checks. It runs the existing DR scripts unchanged; it never rewrites them.
package dr

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Redactor removes credential-shaped text from a line of action output before it is stored or shown anywhere
// . The DR drill prints container logs and command errors, which can carry passwords.
type Redactor struct {
	known []string // exact secret values (e.g. from the apps' .env files), longest first
	inPEM bool
}

var (
	// KEY=value / KEY: value where the key looks secret
	kvRE = regexp.MustCompile(`(?i)\b([A-Z0-9_.-]*(PASS|PASSWD|PASSWORD|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|DSN|CREDENTIAL)[A-Z0-9_.-]*)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	// -p<password> / -p "<password>" / --password=<x> on command lines (mysql style)
	dashPRE = regexp.MustCompile(`(\s-p)("[^"]*"|'[^']*'|\S+)`)
	pwFlag  = regexp.MustCompile(`(?i)(--password[= ])("[^"]*"|'[^']*'|\S+)`)
	// scheme://user:password@host
	urlRE = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)([^@\s/]+)(@)`)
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

// Line returns line with secrets replaced by ***. PEM blocks are hidden whole, across lines.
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
	for _, v := range r.known {
		line = strings.ReplaceAll(line, v, mask)
	}
	line = urlRE.ReplaceAllString(line, "${1}"+mask+"${3}")
	line = kvRE.ReplaceAllString(line, "${1}${3}"+mask)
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

// EnvSecrets reads the values of secret-looking keys from every .env file one level below each dir
// (e.g. /mnt/<pool>/projects/<app>/.env). Values are only kept in memory for the redactor, never stored.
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
				out = append(out, strings.Trim(strings.TrimSpace(v), `"'`))
			}
			fh.Close()
		}
	}
	return out
}

// Capped keeps the first head bytes and the last tail bytes of a stream of lines (SRE-3: 64 KB + 192 KB).
type Capped struct {
	Head, Tail int
	head       strings.Builder
	tail       []string
	tailLen    int
	Dropped    int // lines dropped between head and tail
}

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
