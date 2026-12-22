package main

import (
	"path/filepath"

	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"log"
	"os"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/cluster"
	"github.com/H0m3Lab/guardian/internal/config"
)

func logf(format string, a ...any) { log.Printf(format, a...) }

func (d *daemon) ctxOrBackground() context.Context {
	if d.ctx != nil {
		return d.ctx
	}
	return context.Background()
}

// SummaryKind marks files Guardian wrote; only such a file is ever removed (docs/status-summary-v1.md).
const SummaryKind = "guardian-status/1"

type summary struct {
	Kind        string    `json:"kind"`
	Source      string    `json:"source"`
	Server      string    `json:"server"`
	GeneratedAt time.Time `json:"generated_at"`
	State       string    `json:"state"` // ok | warning | critical | stale | unreachable | unknown
	Headline    string    `json:"headline"`
	Lines       []string  `json:"lines"`
}

func buildSummary(v cluster.View, now time.Time) summary {
	s := summary{Kind: SummaryKind, Source: "Guardian", Server: v.ThisServer, GeneratedAt: now.UTC(), State: "ok", Lines: []string{}}
	rank := map[string]int{"ok": 0, "unknown": 1, "warning": 2, "stale": 3, "unreachable": 4, "critical": 5}
	bump := func(st string) {
		if rank[st] > rank[s.State] {
			s.State = st
		}
	}
	bad := 0
	for _, sv := range v.Servers {
		bump(string(sv.State))
		line := sv.Server + ": " + sv.Summary
		if sv.PowerW != nil {
			line += fmt.Sprintf(" (%.0f W)", *sv.PowerW)
		}
		s.Lines = append(s.Lines, line)
		if sv.State != "ok" {
			bad++
		}
	}
	if v.Pair != nil {
		st := v.Pair.State
		if st == "unknown" {
			st = "warning"
		}
		bump(st)
		s.Lines = append(s.Lines, fmt.Sprintf("Replication %s → %s: %s", v.Pair.Primary, v.Pair.Standby, v.Pair.Summary))
		if v.Pair.State != "ok" {
			bad++
		}
	}
	for _, in := range v.Instances {
		if !in.Self && in.Status != "ok" {
			s.Lines = append(s.Lines, fmt.Sprintf("Guardian on %s: %s (last seen %s)", in.Name, in.Status, lastSeen(in.LastOK)))
		}
	}
	if bad == 0 {
		s.Headline = fmt.Sprintf("All %d servers healthy", len(v.Servers))
		if v.Pair != nil {
			s.Headline += ", replication current"
		}
	} else {
		s.Headline = fmt.Sprintf("%d item(s) need attention", bad)
	}
	return s
}

func lastSeen(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("Jan 2 15:04")
}

// writeSummary writes the optional Stackbrief status file (off by default) atomically, never through a symlink.
func (d *daemon) writeSummary() {
	cfg := d.config()
	if !cfg.Stackbrief.Enabled || cfg.Stackbrief.Path == "" {
		return
	}
	if err := config.ValidOutputPath(cfg.Stackbrief.Path, false); err != nil {
		log.Printf("stackbrief: %v", err)
		return
	}
	b, _ := json.MarshalIndent(buildSummary(d.buildView(), time.Now()), "", " ")
	if err := config.WriteFileNoFollow(cfg.Stackbrief.Path, append(b, '\n'), 0o644); err != nil {
		log.Printf("stackbrief summary: %v", err)
		return
	}
	d.sbPath = cfg.Stackbrief.Path
}

// removeSummary deletes the status file only if it is a regular file Guardian wrote.
func removeSummary(path string) {
	if config.ValidOutputPath(path, false) != nil || config.NoSymlinks(path) != nil {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte(`"kind": "`+SummaryKind+`"`)) && !strings.Contains(string(b), `"kind":"`+SummaryKind+`"`) {
		return
	}
	if err := config.RemoveInside(path); err == nil {
		log.Printf("stackbrief: integration off, removed %s", path)
	}
}

type gateRecord struct {
	RecordedAt time.Time        `json:"recorded_at"`
	Agreement  *drobs.Agreement `json:"agreement"`
	PairState  string           `json:"pair_state"`
	Server     string           `json:"server"`
}

// readGate returns the newest n M2 gate records (observer vs standby-check, one per standby-check run).
func readGate(dir string, n int) []gateRecord {
	txt, err := drobs.ReadTail(filepath.Join(dir, "gate.jsonl"), 64<<10)
	if err != nil {
		return nil
	}
	var out []gateRecord
	lines := strings.Split(strings.TrimSpace(txt), "\n")
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var g gateRecord
		if json.Unmarshal([]byte(lines[i]), &g) == nil && g.Agreement != nil {
			out = append(out, g)
		}
	}
	return out
}
