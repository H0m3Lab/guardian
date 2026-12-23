// peer.go: the peer key, pairing strings, pinned host keys, the ssh client and the parser for requests from peers.
// Used by cmd/guardian: the daemon (reports), DR actions (facts, lock), the settings page (pairing) and peer-api.
// Reads and writes the peer folder on the flash; runs ssh and ssh-keygen. Untrusted: a pasted pairing string, a
// peer's reply, and the request text ssh passes to peer-api.

// Package peer is the link between Guardian instances: SSH with a dedicated key per instance, a forced command
// (`guardian peer-api <caller>`) and a pinned host key per peer. No new port, no new auth system.
// The requests a peer may send are listed at ParseCommand: read-only reports, and the DR lock.
package peer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// --- Names, limits and files ---

// PairPrefix starts every pairing string; MaxReport is the most bytes read from a peer's reply.
const (
	PairPrefix  = "ugpair1"
	ManagedMark = "guardian-peer:"
	ForcedBin   = "/usr/local/sbin/guardian"
	MaxReport   = 4 << 20
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// Paths of the files the peer link uses (overridable for tests).
type Paths struct {
	Dir            string // Guardian peer dir on flash: id_ed25519(.pub), known_hosts
	HostKeyPub     string // this server's SSH host key (public)
	AuthorizedKeys []string
}

// DefaultPaths are the real files on Unraid. authorized_keys exists twice: on the flash (kept across a reboot) and
// live.
func DefaultPaths(pluginDir string) Paths {
	return Paths{
		Dir:            filepath.Join(pluginDir, "peer"),
		HostKeyPub:     "/boot/config/ssh/ssh_host_ed25519_key.pub",
		AuthorizedKeys: []string{"/boot/config/ssh/root/authorized_keys", "/root/.ssh/authorized_keys"},
	}
}

func (p Paths) Key() string        { return filepath.Join(p.Dir, "id_ed25519") }
func (p Paths) KnownHosts() string { return filepath.Join(p.Dir, "known_hosts") }

// --- This server's own peer key ---

// EnsureKey creates this instance's peer key once (ssh-keygen, no passphrase; flash, root only).
func EnsureKey(p Paths, name string) error {
	if _, err := os.Stat(p.Key()); err == nil {
		return nil
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "guardian@"+name, "-f", p.Key()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ssh-keygen: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// --- Pairing strings ---

// Pairing is what one instance hands to another: who it is, where it is, its peer key and its host key.
type Pairing struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	Key       string   `json:"key"`      // base64 ssh-ed25519 blob (instance key)
	HostKey   string   `json:"host_key"` // base64 ssh-ed25519 blob (sshd host key)
	KeyFP     string   `json:"key_fingerprint"`
	HostKeyFP string   `json:"host_key_fingerprint"`
}

// String is the text the admin pastes on the other server. It holds public keys only.
func (pr Pairing) String() string {
	return strings.Join([]string{PairPrefix, pr.Name, strings.Join(pr.Addresses, ","), pr.Key, pr.HostKey}, " ")
}

// OwnPairing builds this instance's pairing string.
func OwnPairing(p Paths, name string, addresses []string) (Pairing, error) {
	k, err := pubBlob(p.Key() + ".pub")
	if err != nil {
		return Pairing{}, fmt.Errorf("peer key: %w", err)
	}
	h, err := pubBlob(p.HostKeyPub)
	if err != nil {
		return Pairing{}, fmt.Errorf("host key: %w", err)
	}
	if len(addresses) == 0 {
		return Pairing{}, errors.New("set this server's addresses first (Settings → This server)")
	}
	return Pairing{Name: name, Addresses: addresses, Key: k, HostKey: h, KeyFP: Fingerprint(k), HostKeyFP: Fingerprint(h)}, nil
}

// pubBlob reads the key part of an ssh-ed25519 public key file; any other kind of key is an error.
func pubBlob(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(b))
	if len(f) < 2 || f[0] != "ssh-ed25519" || !isEd25519Blob(f[1]) {
		return "", errors.New("not an ssh-ed25519 public key")
	}
	return f[1], nil
}

// ParsePairing validates a pasted pairing string strictly.
// Its parts end up in root's authorized_keys. Stops extra ssh options, shell characters or another kind of key from
// getting in. Proven: peer_test.go TestParsePairing, TestPairingAcceptsIPAddressesOnly.
func ParsePairing(s string) (Pairing, error) {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) != 5 || f[0] != PairPrefix {
		return Pairing{}, errors.New("not an Guardian pairing string (expected: ugpair1 <name> <addresses> <key> <host key>)")
	}
	pr := Pairing{Name: f[1], Addresses: strings.Split(f[2], ","), Key: f[3], HostKey: f[4]}
	if !nameRe.MatchString(pr.Name) {
		return Pairing{}, errors.New("invalid server name in pairing string")
	}
	if len(pr.Addresses) == 0 || len(pr.Addresses) > 8 {
		return Pairing{}, errors.New("pairing string needs 1 to 8 addresses")
	}
	for _, a := range pr.Addresses {
		if net.ParseIP(a) == nil { // sshd matches from= against IP addresses only (UseDNS no)
			return Pairing{}, fmt.Errorf("invalid address %q in pairing string (IP addresses only)", a)
		}
	}
	if !isEd25519Blob(pr.Key) || !isEd25519Blob(pr.HostKey) {
		return Pairing{}, errors.New("pairing string keys are not ssh-ed25519 keys")
	}
	if pr.Key == pr.HostKey {
		return Pairing{}, errors.New("instance key and host key must differ")
	}
	pr.KeyFP, pr.HostKeyFP = Fingerprint(pr.Key), Fingerprint(pr.HostKey)
	return pr, nil
}

// isEd25519Blob checks the SSH wire format: string "ssh-ed25519" + string(32-byte key).
func isEd25519Blob(b64 string) bool {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 4+11+4+32 {
		return false
	}
	if binary.BigEndian.Uint32(b[0:4]) != 11 || string(b[4:15]) != "ssh-ed25519" || binary.BigEndian.Uint32(b[15:19]) != 32 {
		return false
	}
	return true
}

// Fingerprint is the "SHA256:..." form ssh-keygen -l prints.
func Fingerprint(b64 string) string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(s[:]), "=")
}

// AuthorizedLine is the one managed line a peer gets in root's authorized_keys.
// The key can run peer-api only, as this one caller name, and only from the peer's addresses. Proven (the line says
// so; sshd enforces it): peer_test.go TestAuthorizedLineRestrictsTheKey.
func AuthorizedLine(pr Pairing) string {
	return fmt.Sprintf(`restrict,from="%s",command="%s peer-api %s" ssh-ed25519 %s %s%s`,
		strings.Join(pr.Addresses, ","), ForcedBin, pr.Name, pr.Key, ManagedMark, pr.Name)
}

// --- known_hosts (Guardian's own file; HostKeyAlias ug-<name> so any of the peer's addresses verifies) ---

func alias(name string) string { return "ug-" + name }

// PinHostKey stores the host key the admin confirmed, in place of an older one for the same name. Proven:
// peer_test.go TestKnownHostsPinning.
func PinHostKey(p Paths, pr Pairing) error {
	lines := readLines(p.KnownHosts())
	var out []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == alias(pr.Name) {
			continue
		}
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	out = append(out, alias(pr.Name)+" ssh-ed25519 "+pr.HostKey)
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	return atomicWrite(p.KnownHosts(), []byte(strings.Join(out, "\n")+"\n"), 0o600)
}

// UnpinHostKey forgets the host key of name. Proven: peer_test.go TestKnownHostsPinning.
func UnpinHostKey(p Paths, name string) error {
	lines := readLines(p.KnownHosts())
	var out []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == alias(name) {
			continue
		}
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return atomicWrite(p.KnownHosts(), []byte(strings.Join(out, "\n")+"\n"), 0o600)
}

// readLines returns nil when the file cannot be read.
func readLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// --- Client: one request to a peer over ssh ---

// ErrWrongHost means the address answered with a different host key (e.g. the service IP moved to the other server).
var ErrWrongHost = errors.New("address answered with a different server's host key")

type FetchResult struct {
	Body    []byte
	Address string
	Tried   []string // "addr: reason" for addresses that failed
}

// Fetch runs `v1 status` on the peer, trying its addresses in order (first: the last one that worked), within budget.
// validate (optional) checks the reply really comes from peerName; a reply from another server counts as a wrong host.
func Fetch(ctx context.Context, p Paths, peerName string, addrs []string, budget time.Duration, validate func([]byte) error) (FetchResult, error) {
	return Call(ctx, p, peerName, addrs, budget, validate, "v1", "status")
}

// Call runs one peer-api request (see ParseCommand) the same way as Fetch.
// The addresses are tried in order until one gives a good reply; all of them share the budget.
func Call(ctx context.Context, p Paths, peerName string, addrs []string, budget time.Duration, validate func([]byte) error, cmdArgs ...string) (FetchResult, error) {
	var res FetchResult
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var lastErr error = errors.New("no address")
	defer func() {
		if res.Body == nil {
			CloseMasters(peerName) // a master left from a failed or hung attempt must not block the next pull
		}
	}()
	for _, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		body, err := run(ctx, p, peerName, a, cmdArgs)
		if err == nil && validate != nil {
			if verr := validate(body); verr != nil {
				err = fmt.Errorf("%w (%v)", ErrWrongHost, verr)
			}
		}
		if err == nil {
			res.Body, res.Address = body, a
			return res, nil
		}
		res.Tried = append(res.Tried, a+": "+err.Error())
		lastErr = err
	}
	return res, lastErr
}

// run sends one request to one address. Only the pinned host key is accepted. Stops another machine, or the other
// server after an address moved, from answering as this peer (untested in this package).
func run(ctx context.Context, p Paths, peerName, addr string, cmdArgs []string) ([]byte, error) {
	os.MkdirAll(controlDir, 0o700)
	args := []string{
		"-F", "/dev/null", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", // ignore root's own ssh settings
		"-i", p.Key(), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + p.KnownHosts(), "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=" + alias(peerName), "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR",
		"-o", "ControlMaster=auto", "-o", "ControlPath=" + controlPath(peerName), "-o", "ControlPersist=120",
		"-T", "root@" + addr,
	}
	args = append(args, cmdArgs...)
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(rctx, "ssh", args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C"} // no SSH agent
	cmd.WaitDelay = 2 * time.Second
	var out, errb bytes.Buffer
	big := &limitWriter{w: &out, n: MaxReport, cancel: cancel}
	cmd.Stdout = big
	cmd.Stderr = &limitWriter{w: &errb, n: 4096}
	err := cmd.Run()
	if big.over {
		return nil, errors.New("peer reply too large")
	}
	if err != nil {
		e := errb.String()
		switch {
		case strings.Contains(e, "REMOTE HOST IDENTIFICATION HAS CHANGED"), strings.Contains(e, "Host key verification failed"):
			return nil, ErrWrongHost
		case ctx.Err() != nil:
			return nil, errors.New("timed out")
		case strings.Contains(e, "Permission denied"):
			return nil, errors.New("refused our key (not paired on that side, or from= address)")
		}
		msg := strings.TrimSpace(lastLine(e))
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(clip(msg, 160))
	}
	return out.Bytes(), nil
}

// limitWriter keeps up to n bytes. Stops a peer from filling the memory with an endless reply (untested).
type limitWriter struct {
	w      *bytes.Buffer
	n      int
	cancel func() // stops the command at once, so an oversized reply fails fast instead of timing out
	over   bool
}

func (l *limitWriter) Write(b []byte) (int, error) {
	if l.w.Len()+len(b) > l.n {
		if !l.over && l.cancel != nil {
			l.cancel()
		}
		l.over = true
		return len(b), nil // discard the rest; the result is already "too large"
	}
	return l.w.Write(b)
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// --- Requests from a peer ---

// Request is one parsed peer-api request.
type Request struct {
	Verb   string // status | dr-facts | lock
	LockOp string // acquire | renew | release
	ID     string // lock id
	Action string // acquire only
}

// The same rules as drlock.ValidID and drlock.Actions; keep them equal.
var (
	lockIDRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	lockActionRE = regexp.MustCompile(`^(drill|promote-dry-run|promote|demote)$`)
)

// ParseCommand validates SSH_ORIGINAL_COMMAND for peer-api. Accepted, exactly (single spaces, nothing else):
//
//	v1 status | v1 dr-facts | v1 lock acquire <id> <action> | v1 lock renew <id> | v1 lock release <id>
//
// No shell is involved anywhere; the lease length is fixed by the receiver (no time argument on the wire).
// Stops a paired key from asking for anything else. Proven: peer_test.go TestParseCommandStrict.
func ParseCommand(orig string) (Request, error) {
	bad := Request{}
	f := strings.Fields(orig)
	if len(f) < 2 || f[0] != "v1" || orig != strings.Join(f, " ") {
		return bad, errors.New("unsupported request")
	}
	switch {
	case len(f) == 2 && (f[1] == "status" || f[1] == "dr-facts"):
		return Request{Verb: f[1]}, nil
	case len(f) == 5 && f[1] == "lock" && f[2] == "acquire" && lockIDRE.MatchString(f[3]) && lockActionRE.MatchString(f[4]):
		return Request{Verb: "lock", LockOp: "acquire", ID: f[3], Action: f[4]}, nil
	case len(f) == 4 && f[1] == "lock" && (f[2] == "renew" || f[2] == "release") && lockIDRE.MatchString(f[3]):
		return Request{Verb: "lock", LockOp: f[2], ID: f[3]}, nil
	}
	return bad, errors.New("unsupported request")
}

// --- Reading and putting back the current pairing (undo of a failed pairing) ---

// PinnedKey returns the host key currently pinned for name ("" when none).
func PinnedKey(p Paths, name string) string {
	for _, l := range readLines(p.KnownHosts()) {
		if f := strings.Fields(l); len(f) == 3 && f[0] == alias(name) {
			return f[2]
		}
	}
	return ""
}

// SetPin pins key for name, or removes the pin when key is "" (used to put back the previous state).
func SetPin(p Paths, name, key string) error {
	if key == "" {
		return UnpinHostKey(p, name)
	}
	return PinHostKey(p, Pairing{Name: name, HostKey: key})
}

// ManagedLine returns name's current Guardian line in an authorized_keys file ("" when none).
func ManagedLine(path, name string) string {
	for _, l := range readLines(path) {
		if isManagedFor(l, name) {
			return l
		}
	}
	return ""
}

// --- Shared ssh connections: one master per address, kept open between requests ---

// controlDir/controlPath: short socket paths (sun_path is ~107 bytes; ssh adds a temp suffix while binding).
const controlDir = "/var/run/ugssh"

func controlPath(name string) string {
	h := sha256.Sum256([]byte(name))
	return fmt.Sprintf("%s/%x-%%C", controlDir, h[:4])
}

// CloseMasters ends any multiplexed ssh connection to name (ssh -O exit on each of its sockets), so a new pin, an
// unpair, or a master stuck after a failed attempt never affects the next connection.
func CloseMasters(name string) {
	h := sha256.Sum256([]byte(name))
	m, _ := filepath.Glob(fmt.Sprintf("%s/%x-*", controlDir, h[:4]))
	for _, s := range m {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctx, "ssh", "-o", "ControlPath="+s, "-O", "exit", "guardian-peer").Run()
		cancel()
		os.Remove(s)
	}
}
