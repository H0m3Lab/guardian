// config.go: the settings file: its layout, defaults and validation; and the credential files.
// Used by all of cmd/guardian, the poller and the cluster package. Reads config.json and <name>.cred in the plugin
// folder on the flash; writes credentials there. Untrusted: settings from the page, an import or an older file.

// Package config loads Guardian's settings (non-secret, JSON on flash) and credential files.
// Credentials are read on demand, held only in memory, and never written back, logged, synced or returned.
//
// Ownership: every instance owns ONLY its own section — its addresses, the targets it
// polls, its intervals and its local settings. Peers read it over the peer link; nothing is edited remotely.
package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// --- Defaults ---

const (
	DefaultDir      = "/boot/config/plugins/guardian"
	DefaultDRDir    = "/boot/config/guardian" // role, peer, dr.conf, boot-guard.sh of the DR scripts
	DefaultFile     = "config.json"
	CurrentSchema   = 2
	defaultSensors  = 300
	defaultEvents   = 900
	defaultInvent   = 86400
	defaultStaleFac = 3
	defaultKeep     = 20
)

// --- Layout of the settings file ---

// Target is one thing this instance polls: a BMC/iDRAC (redfish, ipmi-lan), this host's BMC in-band (ipmi-local),
// or this host's own disks/pools (host). Server names the machine whose hardware it describes.
type Target struct {
	ID           string `json:"id"`
	Server       string `json:"server"`
	Type         string `json:"type"`                    // redfish | ipmi-lan | ipmi-local | host
	Profile      string `json:"profile,omitempty"`       // redfish: idrac8 | generic
	URL          string `json:"url,omitempty"`           // redfish base, e.g. https://bmc.example
	Host         string `json:"host,omitempty"`          // ipmi-lan
	Port         int    `json:"port,omitempty"`          // ipmi-lan, default 623
	Cipher       int    `json:"cipher,omitempty"`        // ipmi-lan cipher suite, default 3
	Credential   string `json:"credential,omitempty"`    // name of <dir>/<name>.cred (keys: user, password)
	TLSSHA256    string `json:"tls_sha256,omitempty"`    // redfish: pinned SHA-256 of the BMC certificate
	InsecureHTTP bool   `json:"insecure_http,omitempty"` // redfish: allow http:// (credentials in clear text)
}

// Peer is another Guardian instance this one is paired with. Addresses are the ones confirmed at pairing time
// (the authorized_keys from= list is written from them once and never regenerated from data a peer sends).
type Peer struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// Intervals are the seconds between two reads of the same kind.
type Intervals struct {
	SensorsSec   int `json:"sensors_s"`
	EventsSec    int `json:"events_s"`
	InventorySec int `json:"inventory_s"`
}

// Stackbrief is the optional status file for another tool. Off by default.
type Stackbrief struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path,omitempty"` // file Guardian writes the status summary to
}

// Backup says how many settings versions are kept, and where an extra copy goes.
type Backup struct {
	KeepVersions int    `json:"keep_versions"`     // config versions kept on flash
	CopyTo       string `json:"copy_to,omitempty"` // optional extra folder for each saved version
}

// DR tells the read-only replication observer where the existing DR scripts keep their files. Local only.
type DR struct {
	Enabled    bool   `json:"enabled"`
	ScriptsDir string `json:"scripts_dir,omitempty"` // e.g. /mnt/<pool>/projects/standby (standby-lib.sh, replicate.sh …)
	DRDir      string `json:"dr_dir,omitempty"`      // role, peer, dr.conf, boot-guard.sh (default DefaultDRDir)
	HomelabDir string `json:"homelab_dir,omitempty"` // older name of dr_dir: read, then moved to dr_dir (never written)
	CronFile   string `json:"cron_file,omitempty"`   // the DR schedule
	// M3a: the paired server that is this server's DR partner. Only it may take this server's DR lock.
	PairPeer string `json:"pair_peer,omitempty"`
	// M3a: target id of the partner's BMC as polled by THIS server, used as "confirmed off" evidence (optional).
	EvidenceTarget string `json:"evidence_target,omitempty"`
	// container name patterns the admin allows to run on the standby (e.g. a test server); others are flagged
	AllowStandbyContainers []string `json:"allow_standby_containers,omitempty"`
}

// Config is one server's whole settings file.
type Config struct {
	Schema      int        `json:"schema"`
	ThisServer  string     `json:"this_server"`
	Addresses   []string   `json:"addresses,omitempty"` // how peers reach this server, in order of preference
	WebURL      string     `json:"web_url,omitempty"`   // this server's Unraid web UI (for "edit on <server>" links)
	DataDir     string     `json:"data_dir"`
	Targets     []Target   `json:"targets"`
	Peers       []Peer     `json:"peers,omitempty"`
	Intervals   Intervals  `json:"intervals"`
	StaleFactor int        `json:"stale_factor"`
	Stackbrief  Stackbrief `json:"stackbrief"`
	Backup      Backup     `json:"backup"`
	DR          DR         `json:"dr"`
}

// --- Allowed names and patterns ---

// ValidID is also the rule for names that come from peers and requests.
var (
	idRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	globRe  = regexp.MustCompile(`^[A-Za-z0-9._*-]{1,64}$`)
	ValidID = idRe.MatchString
)

// --- Loading ---

// Load reads and validates the config file (schema 1 files are converted in memory).
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

// Parse decodes, converts, defaults and validates one config document.
// Unknown fields are refused, so a typing mistake is not silently ignored. Proven: config_test.go
// TestValidateRejectsBadConfig.
func Parse(b []byte) (*Config, error) {
	var probe struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, err
	}
	var c Config
	switch probe.Schema {
	case 1:
		v1, err := parseV1(b)
		if err != nil {
			return nil, err
		}
		c = *v1
	case 0, CurrentSchema:
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported config schema %d", probe.Schema)
	}
	if c.DR.DRDir == "" { // older settings files call it homelab_dir
		c.DR.DRDir = c.DR.HomelabDir
	}
	c.DR.HomelabDir = ""
	c.applyDefaults()
	return &c, c.Validate()
}

// v1 (M1): one shared file listing every server with polled_by on each target.
type v1Config struct {
	Schema     int    `json:"schema"`
	ThisServer string `json:"this_server"`
	DataDir    string `json:"data_dir"`
	Servers    []struct {
		Name    string `json:"name"`
		Address string `json:"address,omitempty"`
		Targets []struct {
			Target
			PolledBy []string `json:"polled_by"`
		} `json:"targets"`
	} `json:"servers"`
	Intervals   Intervals  `json:"intervals"`
	StaleFactor int        `json:"stale_factor"`
	Stackbrief  Stackbrief `json:"stackbrief"`
}

// parseV1 keeps only the targets this server polled, as its own section. Proven: config_test.go
// TestV1ConfigConvertsToThisServersSection.
func parseV1(b []byte) (*Config, error) {
	var v v1Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	c := &Config{Schema: CurrentSchema, ThisServer: v.ThisServer, DataDir: v.DataDir, Intervals: v.Intervals,
		StaleFactor: v.StaleFactor, Stackbrief: v.Stackbrief}
	if c.ThisServer == "" {
		c.ThisServer = hostname()
	}
	for _, s := range v.Servers {
		if s.Name == c.ThisServer && s.Address != "" {
			c.Addresses = []string{s.Address}
		}
		for _, t := range s.Targets {
			for _, p := range t.PolledBy {
				if p == c.ThisServer {
					tt := t.Target
					tt.Server = s.Name
					c.Targets = append(c.Targets, tt)
				}
			}
		}
	}
	return c, nil
}

// hostname is this machine's name in lower case.
func hostname() string {
	h, _ := os.Hostname()
	return strings.ToLower(h)
}

// applyDefaults fills in what is missing. Optional features stay off. Proven: config_test.go
// TestDefaultsStackbriefOff.
func (c *Config) applyDefaults() {
	if c.Schema == 0 {
		c.Schema = CurrentSchema
	}
	if c.ThisServer == "" {
		c.ThisServer = hostname()
	}
	if c.Intervals.SensorsSec <= 0 {
		c.Intervals.SensorsSec = defaultSensors
	}
	if c.Intervals.SensorsSec < 60 {
		c.Intervals.SensorsSec = 60 // BMCs are slow; shorter would expire every poll
	}
	if c.Intervals.EventsSec <= 0 {
		c.Intervals.EventsSec = defaultEvents
	}
	if c.Intervals.InventorySec <= 0 {
		c.Intervals.InventorySec = defaultInvent
	}
	if c.StaleFactor <= 0 {
		c.StaleFactor = defaultStaleFac
	}
	if c.Backup.KeepVersions <= 0 {
		c.Backup.KeepVersions = defaultKeep
	}
	if c.Targets == nil {
		c.Targets = []Target{}
	}
	for i := range c.Targets {
		t := &c.Targets[i]
		if t.Server == "" {
			t.Server = c.ThisServer
		}
		if t.Type == "ipmi-lan" {
			if t.Port == 0 {
				t.Port = 623
			}
			if t.Cipher == 0 {
				t.Cipher = 3
			}
		}
		if t.Type == "redfish" && t.Profile == "" {
			t.Profile = "generic"
		}
	}
}

// --- Validation ---

// Validate rejects anything malformed; callers never act on an invalid config.
// Values end up in cron lines, shell scripts, root's authorized_keys and links on the page, so odd characters stop
// here. Proven: config_test.go TestValidateRejectsBadConfig, TestValidateRejectsUnsafeValues.
func (c *Config) Validate() error {
	if c.Schema != CurrentSchema {
		return fmt.Errorf("unsupported config schema %d", c.Schema)
	}
	if !idRe.MatchString(c.ThisServer) {
		return fmt.Errorf("this_server %q is not a valid name", c.ThisServer)
	}
	if err := validAddresses(c.Addresses); err != nil {
		return fmt.Errorf("addresses: %w", err)
	}
	if c.WebURL != "" && !ValidWebURL(c.WebURL) {
		return errors.New("web_url must be a plain http:// or https:// address (no user name)")
	}
	seen := map[string]bool{}
	for _, t := range c.Targets {
		if err := t.validate(); err != nil {
			return err
		}
		if seen[t.ID] {
			return fmt.Errorf("duplicate target id %q", t.ID)
		}
		seen[t.ID] = true
	}
	peers := map[string]bool{}
	for _, p := range c.Peers {
		if !idRe.MatchString(p.Name) || p.Name == c.ThisServer || peers[p.Name] {
			return fmt.Errorf("peer name %q is not valid or repeated", p.Name)
		}
		peers[p.Name] = true
		if len(p.Addresses) == 0 {
			return fmt.Errorf("peer %s has no address", p.Name)
		}
		if err := validAddresses(p.Addresses); err != nil {
			return fmt.Errorf("peer %s: %w", p.Name, err)
		}
	}
	if c.Stackbrief.Enabled && c.Stackbrief.Path == "" {
		return errors.New("stackbrief: a path is needed when it is enabled")
	}
	if c.Stackbrief.Path != "" {
		if err := ValidOutputPath(c.Stackbrief.Path, false); err != nil {
			return fmt.Errorf("stackbrief path: %w", err)
		}
	}
	if c.Backup.CopyTo != "" {
		if err := ValidOutputPath(c.Backup.CopyTo, true); err != nil {
			return fmt.Errorf("backup copy folder: %w", err)
		}
	}
	if c.Backup.KeepVersions > 500 {
		return errors.New("backup: keep_versions must be 500 or fewer")
	}
	for _, g := range c.DR.AllowStandbyContainers {
		if !globRe.MatchString(g) {
			return fmt.Errorf("allowed standby container pattern %q: letters, digits, . _ - and * only", g)
		}
	}
	if c.DR.PairPeer != "" {
		if _, ok := c.Peer(c.DR.PairPeer); !ok {
			return fmt.Errorf("DR pair member %q is not a paired server", c.DR.PairPeer)
		}
	}
	if c.DR.EvidenceTarget != "" {
		found := false
		for _, t := range c.Targets {
			found = found || t.ID == c.DR.EvidenceTarget
		}
		if !found {
			return fmt.Errorf("DR evidence target %q is not a configured target", c.DR.EvidenceTarget)
		}
	}
	if c.DR.CronFile != "" && !cronFileRe.MatchString(c.DR.CronFile) {
		return fmt.Errorf("DR schedule file %q must be /boot/config/plugins/<plugin>/<name>.cron", c.DR.CronFile)
	}
	if c.DataDir != "" && !strings.HasPrefix(c.DataDir, "/mnt/") && !strings.HasPrefix(c.DataDir, "/var/lib/") {
		return errors.New("data_dir must be under /mnt/ (a pool) or /var/lib/")
	}
	for _, p := range []string{c.DR.ScriptsDir, c.DR.DRDir, c.DR.CronFile, c.DataDir} {
		if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
			return fmt.Errorf("path %q must be absolute and clean", p)
		}
		if p != "" && !pathRe.MatchString(p) {
			return fmt.Errorf("path %q may hold only letters, digits and . _ - /", p)
		}
	}
	return nil
}

// pathRe: folders whose names end up in shell scripts and cron lines. No spaces or shell characters.
var pathRe = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

// ValidWebURL accepts only http(s)://host[:port][/path]: no other scheme (javascript: from a hostile peer would become
// a link on the page), no user name or password. Proven: config_test.go TestValidWebURL.
func ValidWebURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && u.Fragment == "" && !strings.ContainsAny(s, " \t\r\n\"'<>\\")
}

// ValidGlob reports whether g is an acceptable container name pattern.
func ValidGlob(g string) bool { return globRe.MatchString(g) }

// cronFileRe: the only place a DR schedule file may live (Unraid's update_cron reads these).
var cronFileRe = regexp.MustCompile(`^/boot/config/plugins/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.cron$`)

// validate checks one target. Stops a login from travelling in clear text or being sent to a malformed address.
// Proven: config_test.go TestValidateRejectsBadConfig (http without the opt-in), TestValidateRejectsUnsafeValues
// (login in the URL, weak cipher).
func (t Target) validate() error {
	if !idRe.MatchString(t.ID) {
		return fmt.Errorf("target id %q is not valid", t.ID)
	}
	if !idRe.MatchString(t.Server) {
		return fmt.Errorf("target %s: server %q is not valid", t.ID, t.Server)
	}
	if t.Credential != "" && !idRe.MatchString(t.Credential) {
		return fmt.Errorf("target %s: credential name %q is not valid", t.ID, t.Credential)
	}
	switch t.Type {
	case "redfish":
		switch {
		case strings.HasPrefix(t.URL, "https://"):
		case strings.HasPrefix(t.URL, "http://") && t.InsecureHTTP:
		default:
			return fmt.Errorf("target %s: url must start with https:// (http:// needs insecure_http: credentials would travel in clear text)", t.ID)
		}
		if !ValidWebURL(t.URL) { // a password in the URL would reach peers and exports
			return fmt.Errorf("target %s: url must be a plain address (no user name, spaces or quotes)", t.ID)
		}
		if t.TLSSHA256 != "" && len(NormalizeFingerprint(t.TLSSHA256)) != 64 {
			return fmt.Errorf("target %s: tls_sha256 must be a SHA-256 fingerprint", t.ID)
		}
		if t.Profile != "idrac8" && t.Profile != "generic" {
			return fmt.Errorf("target %s: unknown redfish profile %q", t.ID, t.Profile)
		}
	case "ipmi-lan":
		if !hostRe.MatchString(t.Host) {
			return fmt.Errorf("target %s: host required", t.ID)
		}
		if t.Port < 1 || t.Port > 65535 {
			return fmt.Errorf("target %s: port out of range", t.ID)
		}
		switch t.Cipher { // only suites that check AND encrypt with AES
		case 0, 3, 8, 12, 17: // 0 = not set (default 3)
		default:
			return fmt.Errorf("target %s: cipher suite must be 3, 8, 12 or 17 (the others do not encrypt properly)", t.ID)
		}
	case "ipmi-local", "host":
	default:
		return fmt.Errorf("target %s: unknown type %q", t.ID, t.Type)
	}
	return nil
}

// validAddresses: at most 8, IP addresses only. Proven (not an IP): config_test.go TestValidateRejectsBadConfig.
func validAddresses(as []string) error {
	if len(as) > 8 {
		return errors.New("at most 8 addresses")
	}
	for _, a := range as {
		if net.ParseIP(a) == nil { // used in the peers' sshd from= lists, which match IP addresses only
			return fmt.Errorf("%q is not an IP address", a)
		}
	}
	return nil
}

// ValidOutputPath allows files/folders Guardian writes outside its own dir only under the array/pools, never on
// the flash (wear, and the boot device) and never through "..". Symlinks are refused when the file is written.
// Proven: config_test.go TestValidateRejectsBadConfig.
func ValidOutputPath(p string, dir bool) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return errors.New("must be an absolute path without .. or trailing /")
	}
	if !strings.HasPrefix(p, "/mnt/") || strings.Count(p, "/") < 3 {
		return errors.New("must be under /mnt/<share or pool>/ (never on the flash drive)")
	}
	if !dir && strings.HasSuffix(p, "/") {
		return errors.New("must name a file")
	}
	return nil
}

// --- Reading settings ---

// Interval is the time between two reads of kind; an unknown kind gets the sensor interval.
func (c *Config) Interval(kind string) time.Duration {
	switch kind {
	case "events":
		return time.Duration(c.Intervals.EventsSec) * time.Second
	case "inventory":
		return time.Duration(c.Intervals.InventorySec) * time.Second
	}
	return time.Duration(c.Intervals.SensorsSec) * time.Second
}

// StaleLimit is how old a last good reading may be before it is shown as stale.
func (c *Config) StaleLimit() time.Duration {
	return time.Duration(c.StaleFactor) * c.Interval("sensors")
}

// Peer returns the paired server with this name.
func (c *Config) Peer(name string) (Peer, bool) {
	for _, p := range c.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return Peer{}, false
}

// Marshal renders the config the way it is stored (indented, stable field order).
func (c *Config) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// --- Credentials: read when needed, never shown ---

// Credential is a user/password pair. Its String/GoString never reveal the password.
// Proven: config_test.go TestCredentialNeverPrinted.
type Credential struct {
	User     string
	password string
}

func (c Credential) Password() string { return c.password }
func (c Credential) String() string   { return "Credential{" + c.User + ", ***}" }
func (c Credential) GoString() string { return c.String() }
func (c Credential) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"user": c.User, "password": "***"})
}

// LoadCredential reads <dir>/<name>.cred (key=value lines: user, password; host is ignored).
// The name cannot lead outside dir. Proven: config_test.go TestCredentialNameValidated.
// Blanks at the end of a line are cut off, as a file made by hand easily has them. A login saved on the page that really
// ends in one has the line "exact=1" and is taken as it is. Proven: config_test.go TestPasswordEndingInASpace.
func LoadCredential(dir, name string) (Credential, error) {
	if !idRe.MatchString(name) {
		return Credential{}, errors.New("invalid credential name")
	}
	f, err := os.Open(filepath.Join(dir, name+".cred"))
	if err != nil {
		return Credential{}, fmt.Errorf("credential %s: not readable", name) // no path details beyond the name
	}
	defer f.Close()
	var cr Credential
	exact := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimLeft(sc.Text(), " \t"), "=")
		if !ok {
			continue
		}
		switch k {
		case "user":
			cr.User = v
		case "password":
			cr.password = v
		case "exact":
			exact = strings.TrimSpace(v) == "1"
		}
	}
	if !exact {
		cr = Credential{trimEnd(cr.User), trimEnd(cr.password)}
	}
	if cr.User == "" || cr.password == "" {
		return Credential{}, fmt.Errorf("credential %s: user or password missing", name)
	}
	return cr, nil
}

// trimEnd cuts blanks off the end of s.
func trimEnd(s string) string { return strings.TrimRightFunc(s, unicode.IsSpace) }

// CredentialInfo says whether a credential file exists, without reading it.
func CredentialInfo(dir, name string) (set bool, updated time.Time) {
	if !idRe.MatchString(name) {
		return false, time.Time{}
	}
	fi, err := os.Stat(filepath.Join(dir, name+".cred"))
	if err != nil || fi.Size() == 0 {
		return false, time.Time{}
	}
	return true, fi.ModTime()
}

// WriteCredential stores a credential (write-only from the UI). Values may not contain line breaks.
// A line break could add a second key to the file. Proven: config_test.go
// TestWriteCredentialRoundTripAndRejectsLineBreaks, TestCredentialNameValidated.
func WriteCredential(dir, name, user, password string) error {
	if !idRe.MatchString(name) {
		return errors.New("invalid credential name")
	}
	if user == "" || password == "" || strings.ContainsAny(user+password, "\r\n\x00") || len(user) > 64 || len(password) > 128 {
		return errors.New("user and password are required (no line breaks, user ≤ 64, password ≤ 128 characters)")
	}
	p := filepath.Join(dir, name+".cred")
	text := "user=" + user + "\npassword=" + password + "\n"
	if trimEnd(user) != user || trimEnd(password) != password {
		text += "exact=1\n"
	}
	if err := writeAtomic(p, []byte(text), 0o600); err != nil {
		return errors.New("credential could not be written")
	}
	return nil
}

// NormalizeFingerprint turns "AB:CD:..." or "abcd..." into lowercase hex without separators.
// Anything else gives "".
func NormalizeFingerprint(s string) string {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(s))
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return ""
		}
	}
	return s
}
