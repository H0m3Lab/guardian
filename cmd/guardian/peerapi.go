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

// peerAPI is the forced command of a paired peer's key: `guardian peer-api <caller>`. The caller's name comes only
// from this argument (written at pairing), never from the request. Verbs: `v1 status` (M2), `v1 dr-facts` and the
// DR lock verbs (M3a, see peer.ParseCommand and peerDR).
func peerAPI(cfgPath string, args []string, orig string, out io.Writer) int {
	refuse := func(why string) int {
		appendLog("peer-api: refused (%s)", why) // caller and verb only, never payloads
		fmt.Fprintln(os.Stderr, "guardian: request refused")
		return 1
	}
	if len(args) != 1 || !config.ValidID(args[0]) {
		return refuse("bad caller argument")
	}
	caller := args[0]
	cfg, _, err := config.LoadWithFallback(cfgPath, config.Versions{Dir: filepath.Join(filepath.Dir(cfgPath), "versions")})
	if err != nil {
		return refuse("config not loadable")
	}
	if _, ok := cfg.Peer(caller); !ok {
		return refuse("caller " + caller + " is not paired")
	}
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

func appendLog(format string, a ...any) {
	f, err := os.OpenFile("/var/log/guardian.log", os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s "+format+"\n", append([]any{time.Now().Format("2006/01/02 15:04:05")}, a...)...)
}

// unpairAll removes every Guardian peer line from root's authorized_keys (verified edit: all other lines stay
// byte-identical) and Guardian's own known_hosts. Used by the plugin's remove script.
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
