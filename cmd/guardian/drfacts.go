package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drlock"
	"github.com/H0m3Lab/guardian/internal/peer"
)

const (
	drLockPath  = "/var/run/guardian/dr.lock"
	drRunDir    = "/var/run/guardian/actions" // root-only run specs (RAM)
	drRAMLogDir = "/var/log/guardian/actions" // full redacted output (RAM)
	drLease     = 5 * time.Minute             // fixed; renewed every minute by the runner
)

func drLock(cfg *config.Config) drlock.Store {
	return drlock.Store{Path: drLockPath, Self: cfg.ThisServer}
}

func drHistory(pluginDir string) dr.History {
	return dr.History{Path: filepath.Join(pluginDir, "actions.jsonl")}
}

func drDir(cfg *config.Config) string {
	if cfg.DR.DRDir != "" {
		return cfg.DR.DRDir
	}
	return config.DefaultDRDir
}

// MemberFacts is what one pair member reports about itself for DR actions (fresh, never cached).
type MemberFacts struct {
	Server         string            `json:"server"`
	Role           string            `json:"role"`
	Hashes         map[string]string `json:"hashes,omitempty"`
	ScriptsProblem string            `json:"scripts_problem,omitempty"`
	Containers     int               `json:"containers"` // -1 = Docker not running
	At             time.Time         `json:"at"`
}

func readRole(cfg *config.Config) string {
	b, err := os.ReadFile(filepath.Join(drDir(cfg), "role"))
	if err != nil {
		return "unknown"
	}
	r := strings.TrimSpace(string(b))
	switch r {
	case "primary", "standby", "fenced":
		return r
	}
	return "unknown"
}

func countContainers() int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := helper(ctx, "docker", "ps", "-q").Output()
	if err != nil {
		return -1
	}
	return len(strings.Fields(string(out)))
}

func localMemberFacts(cfg *config.Config) MemberFacts {
	m := MemberFacts{Server: cfg.ThisServer, Role: readRole(cfg), Containers: countContainers(), At: time.Now().UTC()}
	h, err := dr.CheckScripts(cfg.DR.ScriptsDir)
	if err != nil {
		m.ScriptsProblem = err.Error()
	} else {
		m.Hashes = h
	}
	return m
}

// peerCall runs one peer-api request against the pair member, trying all its addresses (fresh).
func peerCall(ctx context.Context, cfg *config.Config, paths peer.Paths, budget time.Duration, args ...string) ([]byte, []string, error) {
	p, ok := cfg.Peer(cfg.DR.PairPeer)
	if !ok {
		return nil, nil, fmt.Errorf("pair member %q is not paired", cfg.DR.PairPeer)
	}
	r, err := peer.Call(ctx, paths, p.Name, p.Addresses, budget, nil, append([]string{"v1"}, args...)...)
	return r.Body, r.Tried, err
}

func peerMemberFacts(ctx context.Context, cfg *config.Config, paths peer.Paths) (*MemberFacts, []string, error) {
	b, tried, err := peerCall(ctx, cfg, paths, 25*time.Second, "dr-facts")
	if err != nil {
		return nil, tried, err
	}
	var m MemberFacts
	if err := json.Unmarshal(b, &m); err != nil || m.Server != cfg.DR.PairPeer {
		return nil, tried, fmt.Errorf("unexpected reply from %s", cfg.DR.PairPeer)
	}
	return &m, tried, nil
}

type lockReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// peerLockMember is the pair member as a drlock.Member (its lease is taken over the peer link).
type peerLockMember struct {
	ctx   context.Context
	cfg   *config.Config
	paths peer.Paths
}

func (m peerLockMember) Name() string { return m.cfg.DR.PairPeer }
func (m peerLockMember) op(args ...string) error {
	b, _, err := peerCall(m.ctx, m.cfg, m.paths, 20*time.Second, append([]string{"lock"}, args...)...)
	if err != nil {
		return err
	}
	var r lockReply
	if json.Unmarshal(b, &r) != nil {
		return fmt.Errorf("unexpected lock reply")
	}
	if !r.OK {
		return fmt.Errorf("%s", r.Error)
	}
	return nil
}
func (m peerLockMember) Acquire(id, action string, _ time.Duration) error {
	return m.op("acquire", id, action)
}
func (m peerLockMember) Release(id string) error { return m.op("release", id) }
func (m peerLockMember) Renew(id string) error   { return m.op("renew", id) }

// localLockMember is this server's own lease.
type localLockMember struct {
	st       drlock.Store
	override bool
}

func (m localLockMember) Name() string { return m.st.Self }
func (m localLockMember) Acquire(id, action string, lease time.Duration) error {
	_, err := m.st.Acquire(id, action, m.st.Self, lease, m.override)
	return err
}
func (m localLockMember) Release(id string) error { return m.st.Release(id, m.st.Self) }

// peerDR serves the DR verbs of peer-api: dr-facts for any paired caller (read-only), lock verbs only for the DR
// pair member. The holder is always the forced-command caller name.
func peerDR(cfg *config.Config, caller string, req peer.Request, out io.Writer) int {
	enc := json.NewEncoder(out)
	switch req.Verb {
	case "dr-facts":
		_ = enc.Encode(localMemberFacts(cfg))
		return 0
	case "lock":
		if cfg.DR.PairPeer == "" || caller != cfg.DR.PairPeer {
			appendLog("peer-api: refused lock %s from %s (not the DR pair member)", req.LockOp, caller)
			_ = enc.Encode(lockReply{Error: "only the DR pair member may use this server's DR lock"})
			return 0
		}
		st := drLock(cfg)
		var err error
		switch req.LockOp {
		case "acquire":
			_, err = st.Acquire(req.ID, req.Action, caller, drLease, false)
		case "renew":
			_, err = st.Renew(req.ID, caller, drLease)
		case "release":
			err = st.Release(req.ID, caller)
		}
		appendLog("peer-api: lock %s %s by %s: %v", req.LockOp, req.ID, caller, errOrOK(err))
		if err != nil {
			_ = enc.Encode(lockReply{Error: err.Error()})
			return 0
		}
		_ = enc.Encode(lockReply{OK: true})
		return 0
	}
	return 1
}

func errOrOK(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}
