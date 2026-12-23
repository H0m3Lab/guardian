// The SSH side of pairing: what a paired server may ask here (`guardian peer-api <caller>`), and `guardian unpair-all`.
//
// sshd starts peer-api as root for a paired peer's key; the key's line in authorized_keys fixes the command, so the
// other server can never run anything else. Reads the settings and the daemon's socket, writes /var/log/guardian.log and
// (lock verbs) the DR lock file. Untrusted input: the request text in SSH_ORIGINAL_COMMAND.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/H0m3Lab/guardian/internal/cluster"
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/peer"
)

// --- Requests from a paired server ---

// peerAPI is the forced command of a paired peer's key: `guardian peer-api <caller>`. The caller's name comes only
// from this argument (written at pairing), never from the request. Verbs: `v1 status` (M2), `v1 dr-facts` and the
// DR lock verbs (M3a, see peer.ParseCommand and peerDR).
func peerAPI(cfgPath string, args []string, orig string, out io.Writer) int {
	refuse := func(why string) int {
		appendLog("peer-api: refused (%s)", why) // caller and verb only, never payloads
		fmt.Fprintln(os.Stderr, "guardian: request refused")
		return 1
	}
	// a line in authorized_keys that was edited by hand must not get through with a strange name (untested)
	if len(args) != 1 || !config.ValidID(args[0]) {
		return refuse("bad caller argument")
	}
	caller := args[0]
	cfg, _, err := config.LoadWithFallback(cfgPath, config.Versions{Dir: filepath.Join(filepath.Dir(cfgPath), "versions")})
	if err != nil {
		return refuse("config not loadable")
	}
	// Stops a server that was unpaired but whose SSH line is still there: the settings decide, on every call. (untested)
	if _, ok := cfg.Peer(caller); !ok {
		return refuse("caller " + caller + " is not paired")
	}
	// Stops shell tricks and unknown verbs: only a few exact texts pass. Proven: peer_test.go TestParseCommandStrict.
	req, err := peer.ParseCommand(orig)
	if err != nil {
		return refuse("caller " + caller + ": unsupported request")
	}
	if req.Verb != "status" {
		return peerDR(cfg, caller, req, out)
	}
	resp, err := socketClient(15 * time.Second).Get("http://guardian/v1/peer-report")
	if err == nil {
		// read the whole reply first: a daemon that stops mid-reply must give "daemon down", never half a report
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, peer.MaxReport+1))
		resp.Body.Close()
		if rerr == nil && resp.StatusCode == 200 && len(b) <= peer.MaxReport && json.Valid(b) {
			_, _ = out.Write(b)
			return 0
		}
	}
	// the link works but the daemon does not: say so, so the caller shows "daemon not running", not "unreachable"
	_ = json.NewEncoder(out).Encode(cluster.Report{Schema: cluster.ReportSchema, Server: cfg.ThisServer, Version: version,
		DaemonDown: true, GeneratedAt: time.Now().UTC(), Targets: []model.TargetStatus{}, Peers: []cluster.PeerLink{},
		Config: cluster.PublicConfig{Addresses: []string{}, Targets: []cluster.PublicTarget{}, Peers: []string{}}})
	return 0
}

// appendLog adds a line to the daemon's log from the short-lived commands. No log file (the daemon never ran): the line
// is dropped, because a missing log must never fail the request itself.
func appendLog(format string, a ...any) {
	f, err := os.OpenFile("/var/log/guardian.log", os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006/01/02 15:04:05"), oneLine(fmt.Sprintf(format, a...)))
}

// --- Plugin removal ---

// unpairAll removes every Guardian peer line from root's authorized_keys (verified edit: all other lines stay
// byte-identical) and Guardian's own known_hosts. Used by the plugin's remove script.
// The host keys are kept when a line could not be removed (exit 1), so the remove script can tell the admin.
func unpairAll(cfgPath string) int {
	paths := peer.DefaultPaths(filepath.Dir(cfgPath))
	b, err := os.ReadFile(paths.AuthorizedKeys[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "authorized_keys not readable:", err)
		return 1
	}
	rc := 0
	for _, name := range peer.ManagedPeers(b) {
		if !config.ValidID(name) {
			continue
		}
		if err := peer.SetAuthorized(paths.AuthorizedKeys, name, "", time.Now()); err != nil {
			fmt.Fprintf(os.Stderr, "unpair %s: %v\n", name, err)
			rc = 1
			continue
		}
		fmt.Println("removed Guardian SSH access for", name)
	}
	if rc == 0 {
		_ = os.Remove(paths.KnownHosts())
	}
	return rc
}
