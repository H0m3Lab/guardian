// report.go: the report one instance gives its peers, and the checks on a report that comes in.
// Public and Report are used by the daemon and peer-api (cmd/guardian); DecodeReport by puller.go. Works in memory
// only. Untrusted: everything a peer sends.

// Package cluster builds what one instance tells its peers (its own report) and the combined view every instance
// shows: all servers, every reading labelled with the server that collected it and how current it is.
package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/model"
)

// --- What a peer may see ---

// ReportSchema is the report format this version writes and reads.
const ReportSchema = 1

// PublicTarget is a target as other instances may see it: no credential, no credential name.
type PublicTarget struct {
	ID            string `json:"id"`
	Server        string `json:"server"`
	Type          string `json:"type"`
	Profile       string `json:"profile,omitempty"`
	URL           string `json:"url,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	Cipher        int    `json:"cipher,omitempty"`
	Pinned        bool   `json:"tls_pinned,omitempty"`
	InsecureHTTP  bool   `json:"insecure_http,omitempty"`
	NeedsCred     bool   `json:"needs_credential"`
	CredentialSet bool   `json:"credential_set"`
}

// PublicConfig is an instance's own settings section as shown (read-only) on every other instance.
type PublicConfig struct {
	Addresses         []string         `json:"addresses"`
	WebURL            string           `json:"web_url,omitempty"`
	Targets           []PublicTarget   `json:"targets"`
	Intervals         config.Intervals `json:"intervals"`
	StaleFactor       int              `json:"stale_factor"`
	StackbriefEnabled bool             `json:"stackbrief_enabled"`
	DREnabled         bool             `json:"dr_enabled"`
	KeepVersions      int              `json:"keep_versions"`
	BackupCopy        bool             `json:"backup_copy"`
	Peers             []string         `json:"peers"`
	RestoredFrom      string           `json:"restored_from,omitempty"` // config fell back to a saved version at start
}

// PeerLink is how an instance sees one of its own peers (lets others show "peer daemon last seen").
type PeerLink struct {
	Name    string    `json:"name"`
	Status  string    `json:"status"`
	LastOK  time.Time `json:"last_ok,omitempty"`
	Address string    `json:"address,omitempty"`
}

// Report is what `peer-api ... v1 status` returns: this instance's OWN data only.
type Report struct {
	Schema      int                            `json:"schema"`
	Server      string                         `json:"server"`
	Version     string                         `json:"version"`
	DaemonDown  bool                           `json:"daemon_down,omitempty"`
	GeneratedAt time.Time                      `json:"generated_at"`
	StartedAt   time.Time                      `json:"started_at"`
	Config      PublicConfig                   `json:"config"`
	Targets     []model.TargetStatus           `json:"targets"`
	Power       map[string][]model.PowerSample `json:"power,omitempty"` // server -> last 24 h recorded here
	DR          *drobs.Facts                   `json:"dr,omitempty"`
	Peers       []PeerLink                     `json:"peers"`
}

// Public turns a config into what peers may see. Credential presence comes from credInfo.
// Neither credentials nor their names are copied, only whether one is set (untested).
func Public(c *config.Config, credSet func(name string) bool, restoredFrom string) PublicConfig {
	pc := PublicConfig{Addresses: c.Addresses, WebURL: c.WebURL, Intervals: c.Intervals, StaleFactor: c.StaleFactor,
		StackbriefEnabled: c.Stackbrief.Enabled, DREnabled: c.DR.Enabled, KeepVersions: c.Backup.KeepVersions,
		BackupCopy: c.Backup.CopyTo != "", Targets: []PublicTarget{}, Peers: []string{}, RestoredFrom: restoredFrom}
	if pc.Addresses == nil {
		pc.Addresses = []string{}
	}
	for _, t := range c.Targets {
		pt := PublicTarget{ID: t.ID, Server: t.Server, Type: t.Type, Profile: t.Profile, URL: t.URL, Host: t.Host,
			Port: t.Port, Cipher: t.Cipher, Pinned: t.TLSSHA256 != "", InsecureHTTP: t.InsecureHTTP,
			NeedsCred: t.Type == "redfish" || t.Type == "ipmi-lan"}
		if pt.NeedsCred && t.Credential != "" {
			pt.CredentialSet = credSet(t.Credential)
		}
		pc.Targets = append(pc.Targets, pt)
	}
	for _, p := range c.Peers {
		pc.Peers = append(pc.Peers, p.Name)
	}
	return pc
}

// --- Reading a peer's report: nothing in it is trusted ---

// ErrNewer: the peer is fine, but this server is too old to read its report.
var ErrNewer = errors.New("peer runs a newer Guardian (report schema not understood); update this server")

// DecodeReport parses and validates a peer's report. Everything in it is untrusted: names must be valid ids,
// every free-text string is stripped of control characters and capped.
// Proven: cluster_test.go TestDecodeReportRejectsAndCleans, TestReportWithBadLinkOrPatternIsCleaned.
func DecodeReport(b []byte, wantServer string) (*Report, error) {
	// The format number first: a newer report may have fields this version does not know, and should say "update",
	// not "invalid".
	var probe struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, fmt.Errorf("unreadable report: %v", clip(err.Error(), 100))
	}
	if probe.Schema > ReportSchema {
		return nil, ErrNewer
	}
	if probe.Schema != ReportSchema {
		return nil, fmt.Errorf("unsupported report schema %d", probe.Schema)
	}
	var r Report
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("invalid report: %v", clip(err.Error(), 100))
	}
	// Stops the wrong server from answering, e.g. after its address moved. Proven: cluster_test.go
	// TestDecodeReportRejectsAndCleans.
	if r.Server != wantServer {
		return nil, fmt.Errorf("the address answered as %q, expected %q", clip(r.Server, 64), wantServer)
	}
	// A server may report only what it measured itself, and every name must be a plain id. Stops it from speaking for
	// another server or hiding page code in a name. Proven: cluster_test.go TestDecodeReportRejectsAndCleans.
	check := []string{r.Server}
	for _, t := range r.Targets {
		check = append(check, t.TargetID, t.PolledBy)
		if t.PolledBy != r.Server {
			return nil, fmt.Errorf("report lists a reading collected by %q", clip(t.PolledBy, 64))
		}
	}
	for _, t := range r.Config.Targets {
		check = append(check, t.ID, t.Server)
	}
	for k := range r.Power {
		check = append(check, k)
	}
	for _, p := range r.Peers {
		check = append(check, p.Name)
	}
	check = append(check, r.Config.Peers...)
	for _, n := range check {
		if !config.ValidID(n) {
			return nil, fmt.Errorf("report contains an invalid name %q", clip(n, 64))
		}
	}
	if len(r.Targets) > 200 || len(r.Config.Targets) > 200 || len(r.Peers) > 64 {
		return nil, errors.New("report too large")
	}
	sanitize(reflect.ValueOf(&r).Elem())
	if r.Config.WebURL != "" && !config.ValidWebURL(r.Config.WebURL) {
		r.Config.WebURL = "" // never a link the page would show
	}
	// These patterns excuse containers on the standby, so malformed ones are dropped. Proven: cluster_test.go
	// TestReportWithBadLinkOrPatternIsCleaned.
	if r.DR != nil {
		ok := []string{}
		for _, g := range r.DR.AllowStandbyContainers {
			if config.ValidGlob(g) {
				ok = append(ok, g)
			}
		}
		r.DR.AllowStandbyContainers = ok
	}
	return &r, nil
}

// --- Cleaning text ---

// maxText is the most characters kept of one text.
const maxText = 512

// sanitize walks every string in v: control characters removed, invalid UTF-8 replaced, length capped.
func sanitize(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(cleanText(v.String()))
		}
	case reflect.Ptr, reflect.Interface:
		if !v.IsNil() {
			sanitize(v.Elem())
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				sanitize(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			sanitize(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := v.MapIndex(k)
			c := reflect.New(e.Type()).Elem()
			c.Set(e)
			sanitize(c)
			nk := k
			if k.Kind() == reflect.String {
				nk = reflect.ValueOf(cleanText(k.String())).Convert(k.Type())
				if nk.String() != k.String() {
					v.SetMapIndex(k, reflect.Value{})
				}
			}
			v.SetMapIndex(nk, c)
		}
	}
}

// cleanText also removes the Unicode line and paragraph separators. HTML stays as it is: escaping is the page's job.
// Proven: cluster_test.go TestDecodeReportRejectsAndCleans.
func cleanText(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return -1
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > maxText {
		s = string([]rune(s)[:maxText]) + "…"
	}
	return s
}

// clip shortens untrusted text for an error message.
func clip(s string, n int) string {
	s = cleanText(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
