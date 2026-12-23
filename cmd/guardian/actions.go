// What the Settings page can change: settings, logins, versions, import/export and pairing (api.Backend, write side).
// Called by internal/api for POST /v1/action/<name> and a few reads.
//
// Writes config.json and its versions, .cred files, root's authorized_keys (Guardian's lines only) and Guardian's
// known_hosts. Untrusted input: every request body, the imported file and the pasted pairing string.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/api"
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/peer"
)

// credView is all the page learns about a stored login: its name, whether it is set, and when it changed.
type credView struct {
	Name    string    `json:"name"`
	Set     bool      `json:"set"`
	Updated time.Time `json:"updated,omitempty"`
}

// OwnConfig is this server's full settings section for the Settings page (credential VALUES never included).
func (d *daemon) OwnConfig() any {
	cfg := d.config()
	var creds []credView
	seen := map[string]bool{}
	for _, t := range cfg.Targets {
		if t.Credential == "" || seen[t.Credential] {
			continue
		}
		seen[t.Credential] = true
		set, upd := config.CredentialInfo(d.pluginDir, t.Credential)
		creds = append(creds, credView{Name: t.Credential, Set: set, Updated: upd})
	}
	// taken from authorized_keys itself, not from the settings, so leftover SSH access shows up too
	var managed []string
	if b, err := os.ReadFile(d.peerPaths.AuthorizedKeys[0]); err == nil {
		managed = peer.ManagedPeers(b)
	}
	return map[string]any{"config": cfg, "credentials": creds, "restored_from": d.restoredFrom, "ram_mode": d.ramMode,
		"authorized_peers": managed, "config_path": d.cfgPath}
}

// Pairing returns the text the admin pastes on the other server. It holds public keys only.
func (d *daemon) Pairing() (any, error) {
	cfg := d.config()
	pr, err := peer.OwnPairing(d.peerPaths, cfg.ThisServer, cfg.Addresses)
	if err != nil {
		return nil, api.Userf(err.Error())
	}
	return map[string]any{"pairing": pr.String(), "key_fingerprint": pr.KeyFP, "host_key_fingerprint": pr.HostKeyFP,
		"name": pr.Name, "addresses": pr.Addresses}, nil
}

// Versions lists the saved settings versions, newest first.
func (d *daemon) Versions() (any, error) {
	l, err := d.versions.List()
	if err != nil {
		return nil, err
	}
	if l == nil {
		l = []config.Version{}
	}
	return map[string]any{"versions": l, "keep": d.config().Backup.KeepVersions, "copy_to": d.config().Backup.CopyTo}, nil
}

// --- Export: this server's settings as a file ---

const exportKind = "guardian-export/1"

// exportDoc is the downloaded file. The settings hold names of logins, never the logins.
type exportDoc struct {
	Kind       string         `json:"kind"`
	Server     string         `json:"server"`
	Version    string         `json:"app_version"`
	ExportedAt time.Time      `json:"exported_at"`
	Note       string         `json:"note"`
	Config     *config.Config `json:"config"`
	Peers      []peerPublic   `json:"peers_public"`
}

type peerPublic struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// Export builds the file from the running settings. No secret can be in it: Config has no field for one, and a URL with
// a password is refused by config.Validate. Proven: config_test.go TestValidateRejectsUnsafeValues (the URL part).
func (d *daemon) Export() (any, error) {
	cfg := d.config()
	doc := exportDoc{Kind: exportKind, Server: cfg.ThisServer, Version: version, ExportedAt: time.Now().UTC(), Config: cfg,
		Note: "Settings of this server only. Not included: credentials (.cred files), the peer private key, telemetry history."}
	for _, p := range cfg.Peers {
		doc.Peers = append(doc.Peers, peerPublic{Name: p.Name, Addresses: p.Addresses})
	}
	return doc, nil
}

// --- Actions: one page change at a time ---

// Post runs one action. The API only lets listed names through (api.Actions). actionMu makes changes wait for each
// other, so two browser tabs can never mix their edits. Mistakes by the user come back as api.UserError (shown on the
// page); any other error is only logged.
func (d *daemon) Post(action string, body []byte) (any, error) {
	d.actionMu.Lock()
	defer d.actionMu.Unlock()
	switch action {
	case "dr-prepare":
		return d.drPrepare(body)
	case "dr-start":
		return d.drStart(body)
	case "schedule-on", "schedule-off", "schedule-pause", "schedule-resume":
		return d.schedulePost(action, body)
	case "config":
		var req struct {
			Config json.RawMessage `json:"config"`
		}
		if err := strictJSON(body, &req); err != nil {
			return nil, err
		}
		return d.saveFrom(req.Config, "edit")
	case "import-preview", "import-apply":
		var req struct {
			Doc json.RawMessage `json:"doc"`
		}
		if err := strictJSON(body, &req); err != nil {
			return nil, err
		}
		raw, err := unwrapImport(req.Doc)
		if err != nil {
			return nil, err
		}
		if action == "import-preview" {
			return d.preview(raw, "import")
		}
		return d.saveFrom(raw, "import")
	case "restore":
		var req struct {
			ID      string `json:"id"`
			Preview bool   `json:"preview"`
		}
		if err := strictJSON(body, &req); err != nil {
			return nil, err
		}
		raw, err := d.versions.Read(req.ID)
		if err != nil {
			return nil, api.Userf("version not found")
		}
		if req.Preview {
			return d.preview(raw, "restore")
		}
		return d.saveFrom(raw, "restore")
	case "credential":
		var req struct {
			Name     string `json:"name"`
			User     string `json:"user"`
			Password string `json:"password"`
		}
		if err := strictJSON(body, &req); err != nil {
			return nil, err
		}
		// Blocks path tricks: the name becomes a file name. Proven: config_test.go TestCredentialNameValidated (the same
		// check again inside WriteCredential).
		if !config.ValidID(req.Name) {
			return nil, api.Userf("invalid credential name")
		}
		// only a login some target really uses can be written, so this cannot fill the flash with files (untested)
		used := false
		for _, t := range d.config().Targets {
			used = used || t.Credential == req.Name
		}
		if !used {
			return nil, api.Userf("no target on this server uses a credential named " + req.Name)
		}
		if err := config.WriteCredential(d.pluginDir, req.Name, req.User, req.Password); err != nil {
			return nil, api.Userf(err.Error())
		}
		d.log("credential %s updated from the web UI", req.Name)
		go d.apply(d.ctxOrBackground(), d.config()) // re-poll with the new credential now
		return map[string]any{"ok": true, "name": req.Name}, nil
	case "peer-preview", "peer-add":
		var req struct {
			Pairing     string `json:"pairing"`
			Fingerprint string `json:"confirm_host_key_fingerprint"`
		}
		if err := strictJSON(body, &req); err != nil {
			return nil, err
		}
		pr, err := peer.ParsePairing(req.Pairing)
		if err != nil {
			return nil, api.Userf(err.Error())
		}
		cfg := d.config()
		if pr.Name == cfg.ThisServer {
			return nil, api.Userf("that is this server's own pairing string; paste it on the other server")
		}
		_, exists := cfg.Peer(pr.Name)
		// the preview changes nothing; it shows the fingerprints and the exact SSH line that would be added
		if action == "peer-preview" {
			return map[string]any{"name": pr.Name, "addresses": pr.Addresses, "host_key_fingerprint": pr.HostKeyFP,
				"key_fingerprint": pr.KeyFP, "replaces_existing": exists,
				"line": peer.AuthorizedLine(pr)}, nil
		}
		// Stops pairing with a string nobody looked at: the page must send back the fingerprint from the preview. (untested)
		if req.Fingerprint != pr.HostKeyFP {
			return nil, api.Userf("host key fingerprint not confirmed; preview again and compare it with the other server")
		}
		return d.addPeer(pr)
	case "peer-remove":
		var req struct {
			Name string `json:"name"`
		}
		if err := strictJSON(body, &req); err != nil {
			return nil, err
		}
		return d.removePeer(req.Name)
	}
	return nil, api.Userf("unknown action")
}

// --- Checking what comes in ---

// strictJSON refuses unknown fields, so a misspelled setting is an error and never silently ignored. Only the first
// JSON value is read.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return api.Userf("invalid request: " + clipStr(err.Error(), 120))
	}
	return nil
}

// unwrapImport accepts an export document or a bare config.
// It stops a file with a password or private key in it from being saved as settings, where it would reach every version
// and export. This is a text search for two known shapes, not a full secret scan. (untested)
func unwrapImport(raw json.RawMessage) ([]byte, error) {
	var probe struct {
		Kind   string          `json:"kind"`
		Config json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, api.Userf("the file is not JSON")
	}
	if probe.Kind != "" {
		if probe.Kind != exportKind || len(probe.Config) == 0 {
			return nil, api.Userf("not an Guardian export (or a newer format)")
		}
		raw = probe.Config
	}
	if bytes.Contains(raw, []byte("password=")) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		return nil, api.Userf("the file contains credential or key material; Guardian imports settings only")
	}
	return raw, nil
}

// incoming validates a config for THIS server: same name; peers (trust) are kept as they are, because pairing is
// only changed through pairing (an import or restore never adds or removes SSH trust).
//
// DR execution settings (scripts folder, pair member, evidence target) come only from an edit on this server's own
// page: an import or a restored version keeps the current values.
func (d *daemon) incoming(raw []byte, reason string) (*config.Config, error) {
	c, err := config.Parse(raw)
	if err != nil {
		return nil, api.Userf("settings not valid: " + clipStr(err.Error(), 200))
	}
	cur := d.config()
	// stops loading another server's settings by mistake; they would poll the wrong hardware from here (untested)
	if c.ThisServer != cur.ThisServer {
		return nil, api.Userf(fmt.Sprintf("these settings belong to %q; this server is %q (each server edits only its own settings)", c.ThisServer, cur.ThisServer))
	}
	// Stops settings from adding or removing SSH trust, whatever the file says. (untested)
	c.Peers = cur.Peers
	if reason != "edit" {
		c.DR.ScriptsDir, c.DR.PairPeer, c.DR.EvidenceTarget = cur.DR.ScriptsDir, cur.DR.PairPeer, cur.DR.EvidenceTarget
		c.DR.DRDir = cur.DR.DRDir
		c.DR.CronFile = cur.DR.CronFile // the schedule switch writes this file (M3b)
	}
	// a restored version was already in use on this server, so its addresses are trusted; an "import" is not
	if reason != "edit" && reason != "restore" {
		if err := sameCredentialHosts(cur, c, func(n string) bool { set, _ := config.CredentialInfo(d.pluginDir, n); return set }); err != nil {
			return nil, err
		}
	}
	if err := c.Validate(); err != nil {
		return nil, api.Userf("settings not valid: " + clipStr(err.Error(), 200))
	}
	return c, nil
}

// sameCredentialHosts refuses an imported file that would send a password stored here to another address than today.
// Proven: actions_test.go TestImportCannotRedirectCredential.
func sameCredentialHosts(cur, c *config.Config, stored func(string) bool) error {
	// everything that decides who gets the password, including the TLS pin and the port
	where := func(t config.Target) string {
		return fmt.Sprint(t.Type, "|", t.URL, "|", t.Host, "|", t.Port, "|", t.TLSSHA256)
	}
	known := map[string]map[string]bool{}
	for _, t := range cur.Targets {
		if t.Credential != "" {
			if known[t.Credential] == nil {
				known[t.Credential] = map[string]bool{}
			}
			known[t.Credential][where(t)] = true
		}
	}
	for _, t := range c.Targets {
		// a stored login that no target uses today has no known address, so it is refused as well
		if t.Credential != "" && (known[t.Credential] != nil || stored(t.Credential)) && !known[t.Credential][where(t)] {
			return api.Userf(fmt.Sprintf("target %s would send the saved login %q to another address; change that target on the Settings page instead", t.ID, t.Credential))
		}
	}
	return nil
}

// preview shows what would change, line by line. Nothing is saved. reason is that of the save that may follow, so both
// apply the same checks. Proven: daemon_test.go TestRestorePreviewAllowsAnOldAddress.
func (d *daemon) preview(raw []byte, reason string) (any, error) {
	c, err := d.incoming(raw, reason)
	if err != nil {
		return nil, err
	}
	a, _ := d.config().Marshal()
	b, _ := c.Marshal()
	return map[string]any{"changes": lineDiff(string(a), string(b)), "peers_kept": true}, nil
}

// --- Saving ---

// saveFrom checks raw settings and saves them; reason is the word shown in the version list.
func (d *daemon) saveFrom(raw []byte, reason string) (any, error) {
	c, err := d.incoming(raw, reason)
	if err != nil {
		return nil, err
	}
	return d.save(c, reason)
}

// save writes a version and config.json, then switches the daemon over. When config.json cannot be written the old
// settings stay in use.
func (d *daemon) save(c *config.Config, reason string) (any, error) {
	id, err := config.WriteConfig(d.cfgPath, c, d.versions, reason, time.Now())
	if err != nil && !errors.Is(err, config.ErrCopyFailed) {
		return nil, api.Userf("settings not saved: " + clipStr(err.Error(), 200)) // nothing applied
	}
	warn := ""
	if err != nil {
		warn = err.Error() // only the optional extra copy failed; config.json and the version are saved
	}
	d.log("settings saved (%s, version %s)", reason, id)
	if n := d.dataDirNote(c.DataDir); n != "" {
		warn = strings.TrimPrefix(warn+". "+n, ". ")
	}
	d.apply(d.ctxOrBackground(), c)
	return map[string]any{"ok": true, "version": id, "warning": warn}, nil
}

// dataDirNote: the telemetry folder is opened at the start only. Says so when the saved one is not the one in use.
// Proven: daemon_test.go TestDataDirNote.
func (d *daemon) dataDirNote(want string) string {
	if want == "" || (d.st != nil && filepath.Clean(want) == filepath.Clean(d.st.Dir())) {
		return ""
	}
	if !dirUsable(want) {
		return "the telemetry folder " + want + " does not exist yet; create it (best as its own dataset), then run: /etc/rc.d/rc.guardian restart"
	}
	return "the telemetry folder is used from the next start on; to use it now, run: /etc/rc.d/rc.guardian restart"
}

// --- Pairing: who may log in here over SSH ---

// addPeer pairs (or re-pairs) a server. On any failure the previous pin and authorized line are put back exactly,
// so a failed re-pair never breaks a working pairing.
func (d *daemon) addPeer(pr peer.Pairing) (any, error) {
	// keep the old state first; undo puts exactly this back
	prevPin := peer.PinnedKey(d.peerPaths, pr.Name)
	prevLine := peer.ManagedLine(d.peerPaths.AuthorizedKeys[0], pr.Name)
	undo := func() {
		_ = peer.SetAuthorized(d.peerPaths.AuthorizedKeys, pr.Name, prevLine, time.Now())
		_ = peer.SetPin(d.peerPaths, pr.Name, prevPin)
	}
	// the SSH line goes first: if root's key file cannot be edited safely, nothing else has changed yet
	if err := peer.SetAuthorized(d.peerPaths.AuthorizedKeys, pr.Name, peer.AuthorizedLine(pr), time.Now()); err != nil {
		return nil, api.Userf("pairing not done (nothing changed): " + err.Error())
	}
	if err := peer.PinHostKey(d.peerPaths, pr); err != nil {
		undo()
		return nil, err
	}
	c := *d.config()
	var peers []config.Peer
	for _, p := range c.Peers {
		if p.Name != pr.Name {
			peers = append(peers, p)
		}
	}
	c.Peers = append(peers, config.Peer{Name: pr.Name, Addresses: pr.Addresses})
	res, err := d.save(&c, "pair")
	if err != nil {
		undo()
		return nil, err
	}
	peer.CloseMasters(pr.Name) // the new pin applies to the next connection at once
	d.log("paired with %s (%s), host key %s", pr.Name, strings.Join(pr.Addresses, ","), pr.HostKeyFP)
	return res, nil
}

// removePeer takes back a peer's access. It also cleans up a line or pin left without a config entry
// (e.g. after the config fell back to an older version), so root SSH trust can always be removed from the UI.
func (d *daemon) removePeer(name string) (any, error) {
	// the name is used to find lines in authorized_keys: only a plain name gets that far (also checked in SetAuthorized)
	if !config.ValidID(name) {
		return nil, api.Userf("invalid peer name")
	}
	c := *d.config()
	_, inConfig := c.Peer(name)
	line := peer.ManagedLine(d.peerPaths.AuthorizedKeys[0], name)
	pin := peer.PinnedKey(d.peerPaths, name)
	if !inConfig && line == "" && pin == "" {
		return nil, api.Userf("not paired with " + name)
	}
	if inConfig {
		var peers []config.Peer
		for _, p := range c.Peers {
			if p.Name != name {
				peers = append(peers, p)
			}
		}
		c.Peers = peers
		if c.DR.PairPeer == name { // no DR partner any more: DR actions refuse until a new one is set
			c.DR.PairPeer = ""
		}
		// config first: peer-api reads it on every call, so the peer is refused even before the line is gone
		if _, err := d.save(&c, "unpair"); err != nil {
			return nil, err
		}
	}
	if err := peer.SetAuthorized(d.peerPaths.AuthorizedKeys, name, "", time.Now()); err != nil {
		return nil, api.Userf("settings updated, but the SSH line could not be removed: " + err.Error())
	}
	_ = peer.UnpinHostKey(d.peerPaths, name)
	peer.CloseMasters(name)
	d.log("unpaired %s", name)
	return map[string]any{"ok": true}, nil
}

// --- Small helpers ---

func (d *daemon) log(format string, a ...any) { logf(format, a...) }

// lineDiff is a small line-based diff for the preview (settings files are short).
func lineDiff(a, b string) []string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	n, m := len(al), len(bl)
	// longest common subsequence table: lcs[i][j] = how many lines a[i:] and b[j:] have in common, in order
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case al[i] == bl[j]:
			i, j = i+1, j+1
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, "- "+strings.TrimSpace(al[i]))
			i++
		default:
			out = append(out, "+ "+strings.TrimSpace(bl[j]))
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, "- "+strings.TrimSpace(al[i]))
	}
	for ; j < m; j++ {
		out = append(out, "+ "+strings.TrimSpace(bl[j]))
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// clipStr cuts long error text to n bytes before it goes to the page.
func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
