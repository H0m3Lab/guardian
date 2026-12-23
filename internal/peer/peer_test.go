// peer_test.go: tests pairing strings, the parser for peer requests, the edits of authorized_keys and pinned host
// keys.
// Works on made-up keys and temp files; no ssh runs.

package peer

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// blob is a well-formed ssh-ed25519 public key made from seed.
func blob(seed byte) string {
	b := make([]byte, 0, 51)
	b = binary.BigEndian.AppendUint32(b, 11)
	b = append(b, "ssh-ed25519"...)
	b = binary.BigEndian.AppendUint32(b, 32)
	for i := 0; i < 32; i++ {
		b = append(b, seed+byte(i))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// --- Pairing strings and peer requests ---

// A good string survives a round trip; bad names, addresses, keys and extra words are refused.
func TestParsePairing(t *testing.T) {
	good := strings.Join([]string{PairPrefix, "srv-b", "192.0.2.2,198.51.100.2", blob(1), blob(2)}, " ")
	pr, err := ParsePairing("  " + good + "\n")
	if err != nil || pr.Name != "srv-b" || len(pr.Addresses) != 2 || !strings.HasPrefix(pr.HostKeyFP, "SHA256:") {
		t.Fatalf("%+v %v", pr, err)
	}
	if pr.String() != good {
		t.Fatalf("round trip: %q", pr.String())
	}
	bad := []string{
		"", "ugpair2 a 192.0.2.1 " + blob(1) + " " + blob(2),
		PairPrefix + " a;id 192.0.2.1 " + blob(1) + " " + blob(2),
		PairPrefix + " a 192.0.2.1;id " + blob(1) + " " + blob(2),
		PairPrefix + ` a 192.0.2.1" ` + blob(1) + " " + blob(2),
		PairPrefix + " a 192.0.2.1 " + blob(1) + " " + blob(1),
		PairPrefix + " a 192.0.2.1 AAAAB3NzaC1yc2E= " + blob(2),
		PairPrefix + " a 192.0.2.1 " + blob(1) + " " + blob(2) + " extra",
	}
	for i, s := range bad {
		if _, err := ParsePairing(s); err == nil {
			t.Errorf("case %d accepted: %q", i, s)
		}
	}
}

// Only the listed requests are accepted, with single spaces and nothing after them.
func TestParseCommandStrict(t *testing.T) {
	for orig, want := range map[string]Request{
		"v1 status":                            {Verb: "status"},
		"v1 dr-facts":                          {Verb: "dr-facts"},
		"v1 lock acquire a-1f2e3d4c5b6a drill": {Verb: "lock", LockOp: "acquire", ID: "a-1f2e3d4c5b6a", Action: "drill"},
		"v1 lock renew a-1":                    {Verb: "lock", LockOp: "renew", ID: "a-1"},
		"v1 lock release a-1":                  {Verb: "lock", LockOp: "release", ID: "a-1"},
	} {
		if v, err := ParseCommand(orig); err != nil || v != want {
			t.Errorf("%q: %+v %v", orig, v, err)
		}
	}
	for _, c := range []string{"", "v1", "v1 status; id", "v1  status", "v2 status", "v1 lock-acquire", "v1 status extra",
		"v1 $(id)", "v1 status\n", " v1 status", "bash -c id", "v1 lock acquire a-1 rm", "v1 lock acquire A-1 drill",
		"v1 lock acquire a-1 drill 300", "v1 lock renew a-1 300", "v1 lock release ../x", "v1 lock acquire a-1",
		"v1 lock steal a-1", "v1 lock release a-1;id", "v1 dr-facts x"} {
		if _, err := ParseCommand(c); err == nil {
			t.Errorf("accepted %q", c)
		}
	}
}

// --- authorized_keys ---

// standbyLine is the DR key replication logs in with; Guardian must never touch it.
const standbyLine = `from="198.51.100.2,192.0.2.16" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINyzzzUHZbjwTeJyAZ/M8/B48d6O8AShE/ESh5rx4PYn root@b`

// fixture makes a flash and a live authorized_keys with the same content.
func fixture(t *testing.T, content string) (string, string) {
	d := t.TempDir()
	a, b := filepath.Join(d, "flash_authorized_keys"), filepath.Join(d, "live_authorized_keys")
	os.WriteFile(a, []byte(content), 0o600)
	os.WriteFile(b, []byte(content), 0o600)
	return a, b
}

// otherLines returns the lines Guardian does not manage.
func otherLines(t *testing.T, path string) []string {
	b, _ := os.ReadFile(path)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if !isManaged(l) && l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Pair, pair again, pair a second server, unpair both: every other line stays as it was and the file ends up as it
// began.
func TestAuthorizedKeysKeepsDRTrustByteIdentical(t *testing.T) {
	orig := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhvbWU= admin@pc\r\n" + standbyLine + "\n# comment\n"
	a, b := fixture(t, orig)
	before := otherLines(t, a)
	pr := Pairing{Name: "srv-c", Addresses: []string{"192.0.2.11"}, Key: blob(3), HostKey: blob(4)}
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	steps := []struct {
		name, line string
	}{
		{"srv-c", AuthorizedLine(pr)},
		{"srv-c", AuthorizedLine(pr)}, // re-pair: replaced, not duplicated
		{"other", AuthorizedLine(Pairing{Name: "other", Addresses: []string{"192.0.2.12"}, Key: blob(5), HostKey: blob(6)})},
		{"srv-c", ""},
		{"other", ""},
	}
	for i, s := range steps {
		if err := SetAuthorized([]string{a, b}, s.name, s.line, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		for _, f := range []string{a, b} {
			if got := otherLines(t, f); strings.Join(got, "\n") != strings.Join(before, "\n") {
				t.Fatalf("step %d changed non-Guardian lines in %s:\n%q\nwant\n%q", i, f, got, before)
			}
		}
		if i == 1 {
			c, _ := os.ReadFile(a)
			if strings.Count(string(c), ManagedMark+"srv-c") != 1 {
				t.Fatal("re-pair duplicated the line")
			}
		}
	}
	end, _ := os.ReadFile(a)
	if string(end) != orig {
		t.Fatalf("after unpairing everything the file differs:\n%q\nwant\n%q", end, orig)
	}
	if m, _ := filepath.Glob(a + ".ug-bak-*"); len(m) != 3 {
		t.Fatalf("backups kept: %d (want the last 3)", len(m))
	}
}

// Refused: copies that differ, a link instead of a file, a text with two lines, a line that is not a peer line.
func TestAuthorizedKeysRefusesDriftSymlinksAndInjection(t *testing.T) {
	a, b := fixture(t, standbyLine+"\n")
	os.WriteFile(b, []byte(standbyLine+"\nssh-ed25519 AAAA extra@x\n"), 0o600)
	pr := Pairing{Name: "c", Addresses: []string{"192.0.2.3"}, Key: blob(7), HostKey: blob(8)}
	if err := SetAuthorized([]string{a, b}, "c", AuthorizedLine(pr), time.Now()); err != ErrDrift {
		t.Fatalf("drift: %v", err)
	}
	if c, _ := os.ReadFile(a); string(c) != standbyLine+"\n" {
		t.Fatal("refused edit changed the file")
	}
	a2, _ := fixture(t, standbyLine+"\n")
	link := filepath.Join(filepath.Dir(a2), "link")
	os.Symlink(a2, link)
	if err := SetAuthorized([]string{link}, "c", AuthorizedLine(pr), time.Now()); err == nil {
		t.Fatal("edited through a symlink")
	}
	if err := SetAuthorized([]string{a2}, "c", "ssh-ed25519 AAAA evil\n"+AuthorizedLine(pr), time.Now()); err == nil {
		t.Fatal("multi-line injection accepted")
	}
	if err := SetAuthorized([]string{a2}, "c", standbyLine, time.Now()); err == nil {
		t.Fatal("non-Guardian line accepted")
	}
}

// --- Key limits, pinned host keys, backup copies ---

// 0.5.1: a server nobody ever gave an SSH key has no authorized_keys at all; pairing makes it.
func TestAuthorizedKeysMadeWhenMissing(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "flash", "authorized_keys"), filepath.Join(dir, "live", "authorized_keys")
	line := AuthorizedLine(Pairing{Name: "peer1", Addresses: []string{"192.0.2.7"}, Key: strings.Fields(blob(7))[len(strings.Fields(blob(7)))-1]})
	if !isManagedFor(line, "peer1") {
		t.Fatalf("test line is not a managed line: %s", line)
	}
	if err := SetAuthorized([]string{a, b}, "peer1", "", time.Now()); err != nil || fileExists(a) {
		t.Fatalf("removing from nothing: %v, file made: %v", err, fileExists(a))
	}
	if err := SetAuthorized([]string{a, b}, "peer1", line, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{a, b} {
		got, _ := os.ReadFile(f)
		if string(got) != line+"\n" {
			t.Errorf("%s: %q", f, got)
		}
	}
	if err := SetAuthorized([]string{a, b}, "peer1", "", time.Now()); err != nil {
		t.Errorf("unpair afterwards: %v", err)
	}
	// keys in one file, the other one missing: still drift, nothing written
	c := filepath.Join(dir, "other")
	if err := os.WriteFile(c, []byte("ssh-ed25519 "+blob(9)+" admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone", "authorized_keys")
	for _, fs := range [][]string{{c, gone}, {gone, c}} {
		if err := SetAuthorized(fs, "peer1", line, time.Now()); err != ErrDrift || fileExists(gone) {
			t.Errorf("%v: %v", fs, err)
		}
	}
}

func TestAuthorizedLineRestrictsTheKey(t *testing.T) {
	l := AuthorizedLine(Pairing{Name: "b", Addresses: []string{"192.0.2.2", "198.51.100.2"}, Key: blob(1), HostKey: blob(2)})
	for _, want := range []string{`restrict,`, `from="192.0.2.2,198.51.100.2"`, `command="/usr/local/sbin/guardian peer-api b"`, ManagedMark + "b"} {
		if !strings.Contains(l, want) {
			t.Errorf("line misses %s: %s", want, l)
		}
	}
}

// Pairing again replaces the pinned key; unpairing removes it.
func TestKnownHostsPinning(t *testing.T) {
	p := Paths{Dir: t.TempDir()}
	pr := Pairing{Name: "b", HostKey: blob(2)}
	if err := PinHostKey(p, pr); err != nil {
		t.Fatal(err)
	}
	pr.HostKey = blob(9)
	PinHostKey(p, pr) // re-pair replaces
	b, _ := os.ReadFile(p.KnownHosts())
	if strings.Count(string(b), "ug-b ") != 1 || !strings.Contains(string(b), blob(9)) {
		t.Fatalf("known_hosts: %s", b)
	}
	UnpinHostKey(p, "b")
	if b, _ := os.ReadFile(p.KnownHosts()); strings.Contains(string(b), "ug-b") {
		t.Fatal("unpin left the key")
	}
}

func TestBackupsInTheSameSecondNeverOverwrite(t *testing.T) {
	orig := standbyLine + "\n"
	a, _ := fixture(t, orig)
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) // both edits in the same second
	for _, n := range []string{"x", "y"} {
		pr := Pairing{Name: n, Addresses: []string{"192.0.2.9"}, Key: blob(byte(len(n) * 7)), HostKey: blob(99)}
		if err := SetAuthorized([]string{a}, n, AuthorizedLine(pr), now); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := filepath.Glob(a + ".ug-bak-*")
	if len(m) != 2 {
		t.Fatalf("backups: %v", m)
	}
	if b, _ := os.ReadFile(m[0]); string(b) != orig {
		t.Fatalf("the oldest backup is not the original file: %q", b)
	}
}

func TestPairingAcceptsIPAddressesOnly(t *testing.T) {
	if _, err := ParsePairing(strings.Join([]string{PairPrefix, "b", "srv-b.lan", blob(1), blob(2)}, " ")); err == nil {
		t.Fatal("host name accepted (sshd from= matches IPs only; the pairing would never work)")
	}
}

// A key of the admin with a similar comment is left alone when pairing and unpairing.
func TestLookalikeLineIsNotOurs(t *testing.T) {
	mine := AuthorizedLine(Pairing{Name: "c", Addresses: []string{"192.0.2.3"}, Key: blob(7), HostKey: blob(8)})
	if !isManagedFor(mine, "c") {
		t.Fatal("our own line is not recognised")
	}
	other := "ssh-ed25519 " + blob(9) + " " + ManagedMark + "c" // the admin's own key with a similar comment
	a, b := fixture(t, other+"\n")
	for i, l := range []string{mine, ""} { // pair, then unpair
		if err := SetAuthorized([]string{a, b}, "c", l, time.Now().Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if c, _ := os.ReadFile(a); !strings.HasPrefix(string(c), other+"\n") {
			t.Fatalf("step %d touched a key that is not ours: %q", i, c)
		}
	}
}
