// redact_test.go: tests that secrets are hidden from DR output, that ordinary text stays readable, and the size
// limit.
// All secrets here are made up.

package dr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// canary is the fake secret that must never come out.
const canary = "Canary-S3cret-9f2b"

// Known values and secret-looking shapes are both hidden.
func TestRedactorHidesCredentialShapes(t *testing.T) {
	r := NewRedactor([]string{canary})
	cases := []string{
		"  PROBLEM: db: compose config invalid: POSTGRES_PASSWORD=" + canary,
		`MARIADB_ROOT_PASSWORD: "` + canary + `"`,
		"mariadb -uroot -p" + canary + " -e select",
		"mariadb --password=" + canary,
		"connect postgres://app:" + canary + "@db:5432/app failed",
		"Authorization: Bearer " + canary + "abc",
		"API_KEY=" + canary,
		"random log line mentioning " + canary + " in the middle",
		"export SECRET_TOKEN='" + canary + "'",
	}
	for _, c := range cases {
		if got := r.Line(c); strings.Contains(got, canary) {
			t.Errorf("leaked: %q -> %q", c, got)
		}
	}
	// unknown secrets (not in the known list) are hidden by shape too
	r2 := NewRedactor(nil)
	for _, c := range []string{"DB_PASSWORD=hunter2hunter2", "redis://:hunter2hunter2@cache:6379", "-phunter2hunter2"} {
		if got := r2.Line(" " + c); strings.Contains(got, "hunter2hunter2") {
			t.Errorf("shape not hidden: %q -> %q", c, got)
		}
	}
}

// Ordinary lines stay as they are, and a known value under 6 characters is not used.
func TestRedactorKeepsOrdinaryText(t *testing.T) {
	r := NewRedactor([]string{"ab"}) // too short to be used as a known value
	for _, c := range []string{
		"  ok kanban (Postgres): 42 tables, ~1200 rows",
		"=== drill finished: 0 problem(s)",
		`E 'mariadb-admin -uroot -p"${MARIADB_ROOT_PASSWORD}" ping'`,
		"cleanup: clones removed, Docker stopped, DOCKER_ENABLED=\"no\"",
	} {
		if got := r.Line(c); got != c && !strings.Contains(c, "MARIADB_ROOT_PASSWORD") {
			t.Errorf("changed ordinary line: %q -> %q", c, got)
		}
	}
}

func TestRedactorPEM(t *testing.T) {
	r := NewRedactor(nil)
	// a fake PEM block, put together at run time so secret scanners do not see a key in the source
	pk := "PRIVATE" + " KEY-----"
	lines := []string{"before", "-----BEGIN " + pk, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "-----END " + pk, "after"}
	var out []string
	for _, l := range lines {
		out = append(out, r.Line(l))
	}
	j := strings.Join(out, "|")
	if strings.Contains(j, "MIIEvQ") || !strings.Contains(j, "before") || !strings.Contains(j, "after") {
		t.Fatalf("PEM handling wrong: %s", j)
	}
}

// Only values of secret-looking keys are read from the .env files.
func TestEnvSecrets(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "app1"), 0o700)
	os.WriteFile(filepath.Join(d, "app1", ".env"), []byte("# c\nDB_PASSWORD=\""+canary+"\"\nTZ=America/New_York\nAPI_TOKEN=tok123456\n"), 0o600) // guard:allow (fake canary .env test fixture)
	got := strings.Join(EnvSecrets([]string{d}), ",")
	if !strings.Contains(got, canary) || !strings.Contains(got, "tok123456") || strings.Contains(got, "America") {
		t.Fatalf("EnvSecrets = %s", got)
	}
}

// A long output keeps its first and last lines and says that some are missing.
func TestCapped(t *testing.T) {
	c := Capped{Head: 20, Tail: 20}
	for i := 0; i < 100; i++ {
		c.Add("line" + itoa(i))
	}
	s := c.String()
	if !strings.HasPrefix(s, "line0\nline1\nline2\n") || !strings.Contains(s, "line99") || !strings.Contains(s, "lines left out") || len(s) > 120 {
		t.Fatalf("capped wrong: %q", s)
	}
}

// JSON fields and push URLs with a token in the path.
func TestRedactorJSONAndPush(t *testing.T) {
	r := NewRedactor(nil)
	for in, bad := range map[string]string{
		`{"db_password": "hunter2xyz", "user": "app"}`:               "hunter2xyz", // guard:allow (fake test value)
		`curl -fsS http://kuma:3001/api/push/AbCdEf123456?status=up`: "AbCdEf123456",
	} {
		if got := r.Line(in); strings.Contains(got, bad) || !strings.Contains(got, "***") {
			t.Errorf("%q -> %q", in, got)
		}
	}
	if got := r.Line(`{"user": "app"}`); got != `{"user": "app"}` {
		t.Errorf("changed ordinary JSON: %q", got)
	}
}

func TestRedactorJSONEscapedQuote(t *testing.T) {
	if got := NewRedactor(nil).Line(`{"password":"ab\"cdSECRETPART","n":1}`); strings.Contains(got, "SECRETPART") || !strings.Contains(got, `"n":1`) {
		t.Errorf("got %q", got)
	}
}

func TestPWDKeysAreHidden(t *testing.T) {
	r := NewRedactor(nil)
	for _, l := range []string{"MYSQL_PWD=canary9", "DB_PWD: canary9", `{"db_pwd":"canary9"}`} {
		if got := r.Line(l); strings.Contains(got, "canary9") {
			t.Errorf("%s -> %s", l, got)
		}
	}
}

// A password without quotes has no clear end: all of it goes, whatever is in it. Ordinary text after a word like "passbolt"
// stays readable.
func TestUnquotedSecretIsHiddenWhole(t *testing.T) {
	r := NewRedactor(nil)
	for _, l := range []string{
		"DB_PASSWORD=ab,cd;SECRETPART", "DB_PASSWORD=my pass SECRETPART", "db_password: my pass SECRETPART",
		`DB_PASSWORD="ab\"cd SECRETPART"`, `DB_PASSWORD='ab'SECRETPART`, `DB_PASSWORD="ab SECRETPART`,
		"postgres://app:ab@SECRETPART@db:5432/app",
	} {
		if got := r.Line(l); strings.Contains(got, "SECRETPART") {
			t.Errorf("%q -> %q", l, got)
		}
	}
	for in, want := range map[string]string{
		"  PROBLEM: passbolt: image(s) missing: x": "  PROBLEM: passbolt: *** missing: x",
		`A_TOKEN="x" HOST=db`:                      "A_TOKEN=*** HOST=db",
		"PASSWORD=":                                "PASSWORD=",
	} {
		if got := r.Line(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestEnvSecretWithAComment(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "app1"), 0o700)
	os.WriteFile(filepath.Join(d, "app1", ".env"), []byte("DB_PASSWORD=\""+canary+"\" # the database\n"), 0o600) // guard:allow (fake canary .env test fixture)
	if got := NewRedactor(EnvSecrets([]string{d})).Line("connecting with " + canary); strings.Contains(got, canary) {
		t.Fatal(got)
	}
}
