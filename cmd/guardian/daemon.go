// The daemon (`guardian daemon`, started by rc.guardian): start-up order, the running poller and peer puller, the DR
// observer loop, and the read side of the page API (api.Backend).
//
// Reads: config.json, the saved snapshot, the DR script files (through drobs), hardware targets and paired peers.
// Writes: the data dir (or RAM), a first config version, the optional Stackbrief file. It never starts a DR action by
// itself; that only follows a request from the page (drdaemon.go). Untrusted input: reports from peers, checked in
// internal/cluster.

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/H0m3Lab/guardian/internal/api"
	"github.com/H0m3Lab/guardian/internal/cluster"
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drlock"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/peer"
	"github.com/H0m3Lab/guardian/internal/poller"
	"github.com/H0m3Lab/guardian/internal/store"
)

// daemon is the whole running state. mu guards the fields that a settings change swaps (cfg, p, pl, dr, cancelRun,
// runDone, restoredFrom); take what you need under mu, then work without it.
type daemon struct {
	cfgPath      string
	pluginDir    string
	versions     config.Versions
	peerPaths    peer.Paths
	st           *store.Store
	ramMode      bool
	start        time.Time
	restoredFrom string

	mu        sync.RWMutex
	cfg       *config.Config
	p         *poller.Poller
	pl        *cluster.Puller
	dr        *drobs.Facts
	cancelRun context.CancelFunc
	runDone   chan struct{}

	ctx          context.Context
	observeEvery time.Duration
	peerEvery    time.Duration
	applyMu      sync.Mutex // one switch to new settings at a time
	actionMu     sync.Mutex // one settings change (or DR prepare/start) at a time
	nonces       dr.Nonces  // prepared DR actions waiting for start (single use)
	gateMu       sync.Mutex // guards lastGate: the observer loop and a settings change can collect at the same time
	lastGate     time.Time  // the last standby-check run that is in gate.jsonl
}

// runDaemon starts everything and blocks until SIGTERM/SIGINT. Returns 1 when the settings, the data dir or the
// socket cannot be used. An unusable pool is not a reason to stop: it then runs on RAM.
func runDaemon(cfgPath, dataOverride string, observeEvery, peerEvery time.Duration) int {
	log.SetFlags(log.LstdFlags)
	log.SetOutput(cleanLog{os.Stderr}) // what a BMC or a peer sends can end up in an error text
	pluginDir := filepath.Dir(cfgPath)
	versions := config.Versions{Dir: filepath.Join(pluginDir, "versions")}
	// --- Settings: first start, fallback to a saved version, one version to go back to ---
	if made, err := config.FirstRun(cfgPath, versions, time.Now()); err != nil {
		log.Printf("first start: settings not written: %v", err)
	} else if made {
		log.Printf("first start: wrote %s with this server's own disks only; add the rest on the Settings page", cfgPath)
	}
	cfg, restored, err := config.LoadWithFallback(cfgPath, versions)
	if err != nil {
		log.Printf("config: %v", err)
		return 1
	}
	if restored != "" {
		log.Printf("config.json was missing or not valid; running on saved version %s (fix or re-save the settings)", restored)
	}
	if l, _ := versions.List(); len(l) == 0 { // keep the file as it was before this version first ran (rollback)
		if b, err := os.ReadFile(cfgPath); err == nil {
			if _, err := versions.Save(b, "initial", time.Now(), cfg.Backup.KeepVersions, ""); err != nil {
				log.Printf("config version: %v", err)
			}
		}
	}
	removeRawOutput(drLock(cfg), drRAMLogDir)
	// --- Data dir: the pool, or RAM when the pool is not there ---
	dataDir, ram := cfg.DataDir, dataOverride != ""
	if ram {
		dataDir = dataOverride
	}
	if dataDir == "" || !dirUsable(dataDir) {
		log.Printf("data dir %q not available, using RAM (/var/lib/guardian) until next restart", dataDir)
		dataDir, ram = "/var/lib/guardian", true
	}
	st, err := store.Open(dataDir)
	if err != nil {
		log.Printf("store: %v", err)
		return 1
	}
	d := &daemon{cfgPath: cfgPath, pluginDir: pluginDir, versions: versions, peerPaths: peer.DefaultPaths(pluginDir),
		st: st, ramMode: ram, start: time.Now(), restoredFrom: restored, cfg: cfg, observeEvery: observeEvery, peerEvery: peerEvery}
	// a server without a peer key still monitors itself, so this is not fatal
	if err := peer.EnsureKey(d.peerPaths, cfg.ThisServer); err != nil {
		log.Printf("peer key: %v (pairing unavailable)", err)
	}
	// a missing or damaged snapshot just means starting empty
	var snap []model.TargetStatus
	_ = st.ReadJSON("targets.json", &snap)
	for _, g := range readGate(st.Dir(), 1) { // never record the same standby-check run twice (restarts)
		d.lastGate = g.Agreement.CheckAt
	}
	d.prunePower()

	// --- Poller and puller, then the socket, then the background loops ---
	// The socket comes after startRun: a request that came in earlier found no poller and crashed. Proven:
	// start_test.go TestFirstRequestFindsARunningDaemon.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	d.ctx = ctx
	d.startRun(ctx, snap)
	l, err := api.Listen(sockPath)
	if err != nil {
		log.Printf("socket: %v", err)
		stop()
		d.stopRun()
		return 1
	}
	srv := &http.Server{Handler: api.Handler(d), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(l) }()
	go d.housekeeping(ctx)
	go d.unlockLoop(ctx)
	go d.observerLoop(ctx)

	log.Printf("guardian %s started as %s, %d target(s), %d peer(s), data in %s", version, cfg.ThisServer, len(cfg.Targets), len(cfg.Peers), dataDir)
	// --- Shutdown: stop polling, let open requests finish (5 s at most), save the last readings ---
	<-ctx.Done()
	d.stopRun()
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shut)
	_ = os.Remove(sockPath)
	d.saveSnapshot()
	log.Printf("guardian stopped")
	return 0
}

// startRun starts the poller and the peer puller for the current config (again after every settings change).
func (d *daemon) startRun(parent context.Context, restore []model.TargetStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := d.cfg
	ctx, cancel := context.WithCancel(parent)
	// the poller hands every power reading to the history; a failed write is logged and polling goes on
	p := poller.New(cfg, d.pluginDir, func(server string, s model.PowerSample) {
		if err := d.st.AppendPower(server, s); err != nil {
			log.Printf("power history: %v", err)
		}
	})
	p.Restore(restore)
	// Stops one server's report from being shown as another's: the reply must carry the name we asked for. An address
	// that answers as somebody else (a service IP that moved) counts as failed and the next one is tried. A reply that
	// is not JSON passes here and is refused by cluster.DecodeReport. (this check itself: untested)
	pl := cluster.NewPuller(func(c context.Context, name string, addrs []string, budget time.Duration) ([]byte, string, []string, error) {
		r, err := peer.Fetch(c, d.peerPaths, name, addrs, budget, func(b []byte) error {
			var probe struct {
				Server string `json:"server"`
			}
			if json.Unmarshal(b, &probe) == nil && probe.Server != name {
				return fmt.Errorf("answered as %q", probe.Server)
			}
			return nil
		})
		return r.Body, r.Address, r.Tried, err
	}, d.st)
	pl.Every = d.peerEvery
	pl.Restore(cfg.Peers)
	if d.pl != nil { // keep what we already know about peers across a settings change
		for _, s := range d.pl.States() {
			pl.Seed(s)
		}
	}
	done := make(chan struct{})
	d.p, d.pl, d.cancelRun, d.runDone = p, pl, cancel, done
	go func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); p.Run(ctx) }()
		go func() { defer wg.Done(); pl.Run(ctx, cfg.Peers) }()
		wg.Wait()
		close(done)
	}()
}

// stopRun stops the poller and the puller and waits until both have really ended.
func (d *daemon) stopRun() {
	d.mu.RLock()
	cancel, done := d.cancelRun, d.runDone
	d.mu.RUnlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// apply switches to a new, already saved config.
// The order matters: stop, take the last readings, swap the settings, start again with those readings, so the page
// never goes empty. A changed or switched-off Stackbrief path has its old file removed.
func (d *daemon) apply(ctx context.Context, cfg *config.Config) {
	d.applyMu.Lock() // one at a time: two at once would leave a poller running for ever
	defer d.applyMu.Unlock()
	d.stopRun()
	d.mu.RLock()
	snap := d.p.Snapshot()
	oldSB := d.cfg.Stackbrief
	d.mu.RUnlock()
	d.mu.Lock()
	if cfg != d.cfg { // a new login keeps the running settings, and so the notice that they are a saved version
		d.restoredFrom = ""
	}
	snap = keepReadings(d.cfg.Targets, cfg.Targets, snap)
	d.cfg = cfg
	d.mu.Unlock()
	if oldSB.Path != "" && (!cfg.Stackbrief.Enabled || cfg.Stackbrief.Path != oldSB.Path) {
		removeSummary(oldSB.Path)
	}
	d.startRun(ctx, snap)
	go d.collectDR(ctx)
}

// keepReadings drops the last readings of a target that now points at other hardware: they would be shown as the new
// one's until its first good reading. Proven: daemon_test.go TestKeepReadingsOnlyForTheSameHardware.
func keepReadings(old, now []config.Target, snap []model.TargetStatus) []model.TargetStatus {
	where := func(ts []config.Target) map[string]string {
		m := map[string]string{}
		for _, t := range ts {
			m[t.ID] = fmt.Sprint(t.Server, "|", t.Type, "|", t.URL, "|", t.Host, "|", t.Port)
		}
		return m
	}
	was, is := where(old), where(now)
	var out []model.TargetStatus
	for _, s := range snap {
		if is[s.TargetID] == was[s.TargetID] {
			out = append(out, s)
		}
	}
	return out
}

// config returns the current settings. Treat them as read-only: a change makes a new Config and goes through apply.
func (d *daemon) config() *config.Config {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg
}

// --- Background loops: snapshot, history pruning, DR observer ---

// saveSnapshot writes the last readings to the data dir, for the next start.
func (d *daemon) saveSnapshot() {
	d.mu.RLock()
	p := d.p
	d.mu.RUnlock()
	if p == nil {
		return
	}
	if err := d.st.WriteJSON("targets.json", p.Snapshot()); err != nil {
		log.Printf("snapshot: %v", err)
	}
}

func (d *daemon) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	day := time.NewTicker(24 * time.Hour)
	defer day.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.saveSnapshot() // snapshot every minute so a restart shows the last known (then stale) data
			removeRawOutput(drLock(d.config()), drRAMLogDir)
		case <-day.C:
			d.prunePower()
		}
	}
}

// prunePower drops power readings older than a week. A failure keeps the whole history and is only logged.
func (d *daemon) prunePower() {
	if err := d.st.PrunePower(time.Now()); err != nil {
		log.Printf("power history not shortened: %v", err)
	}
}

// removeRawOutput deletes the raw (unredacted) DR output that a killed runner left in RAM, never that of an action that
// starts or runs. The files are listed before the lock is read: a runner attaches itself to the lock before it makes its
// file, so the owner of a listed file is either seen on the lock or gone. The file of the lock's own id always stays, also
// while no runner is attached yet. Proven: daemon_test.go TestRawOutputOfAKilledRunnerGoes.
func removeRawOutput(lock drlock.Store, dir string) {
	raws, _ := filepath.Glob(filepath.Join(dir, "*.raw"))
	if len(raws) == 0 {
		return
	}
	l, _, err := lock.Current()
	if err != nil || (l != nil && l.Pid != 0) {
		return
	}
	for _, r := range raws {
		if l == nil || filepath.Base(r) != l.ID+".raw" {
			_ = os.Remove(r)
		}
	}
}

// unlockLoop gives back DR locks on the pair member that could not be given back when their action ended. In a loop of
// its own: the other server may take long to answer.
func (d *daemon) unlockLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			retryUnlocks(peerLockMember{ctx: ctx, cfg: d.config(), paths: d.peerPaths, notes: d.pluginDir}, time.Now())
		}
	}
}

// cleanLog removes control characters from log lines, so a text from a BMC or a peer cannot fake a log line or send
// commands to the terminal of whoever reads the log. Proven: daemon_test.go TestLogLinesStayOneLine.
type cleanLog struct{ w io.Writer }

func (c cleanLog) Write(b []byte) (int, error) {
	if _, err := io.WriteString(c.w, oneLine(string(b))+"\n"); err != nil {
		return 0, err
	}
	return len(b), nil
}

// oneLine is s without the line break at its end; any other control character becomes a space.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimRight(s, "\n"))
}

// observerLoop refreshes the DR facts and the Stackbrief file every observeEvery, until the daemon stops.
func (d *daemon) observerLoop(ctx context.Context) {
	tick := time.NewTicker(d.observeEvery)
	defer tick.Stop()
	select { // let the first peer pulls land
	case <-ctx.Done():
		return
	case <-time.After(min(20*time.Second, d.observeEvery)):
	} // let the first peer pulls land
	for {
		d.collectDR(ctx)
		d.writeSummary()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// collectDR reads the DR facts (read-only commands, see internal/drobs) and keeps them for the page and for peers.
// Each new standby-check run also adds one line to gate.jsonl: did Guardian and standby-check agree?
func (d *daemon) collectDR(ctx context.Context) {
	cfg := d.config()
	if !cfg.DR.Enabled {
		d.mu.Lock()
		d.dr = nil
		d.mu.Unlock()
		return
	}
	// PoolAllowed is off in RAM mode: the array is stopping then, and a read on the pool could keep it busy
	s := drobs.Settings{ScriptsDir: cfg.DR.ScriptsDir, DRDir: drDir(cfg), CronFile: cfg.DR.CronFile,
		PoolAllowed: !d.ramMode, ManagedMark: peer.ManagedMark}
	f := drobs.Collect(ctx, s, drobs.ExecRunner{Timeout: 15 * time.Second}, time.Now())
	f.AllowStandbyContainers = cfg.DR.AllowStandbyContainers
	d.mu.Lock()
	d.dr = f
	d.mu.Unlock()
	d.recordGate(d.buildView().Pair, cfg.ThisServer)
}

// recordGate adds the comparison to gate.jsonl, once per standby-check run. Proven: daemon_test.go TestGateRecordedOnce.
func (d *daemon) recordGate(p *drobs.PairView, server string) {
	if p == nil || p.Agreement == nil {
		return
	}
	d.gateMu.Lock()
	defer d.gateMu.Unlock()
	if !p.Agreement.CheckAt.After(d.lastGate) {
		return
	}
	d.lastGate = p.Agreement.CheckAt
	rec := map[string]any{"recorded_at": time.Now().UTC(), "agreement": p.Agreement, "pair_state": p.State, "server": server}
	if err := d.st.AppendLine("gate.jsonl", rec, 1<<20); err != nil {
		log.Printf("gate record: %v", err)
	}
}

// credSet says whether a login is stored, never what it is.
func (d *daemon) credSet(name string) bool {
	set, _ := config.CredentialInfo(d.pluginDir, name)
	return set
}

// public is the part of the settings that peers may see.
func (d *daemon) public() cluster.PublicConfig {
	d.mu.RLock()
	cfg, restored := d.cfg, d.restoredFrom
	d.mu.RUnlock()
	return cluster.Public(cfg, d.credSet, restored)
}

// buildView joins this server's own readings with what the peers reported last.
func (d *daemon) buildView() cluster.View {
	d.mu.RLock()
	cfg, p, pl, dr := d.cfg, d.p, d.pl, d.dr
	d.mu.RUnlock()
	self := cluster.Self{Name: cfg.ThisServer, Version: version, Config: d.public(), Targets: p.Snapshot(),
		StaleLimit: cfg.StaleLimit(), DR: dr,
		PairPeer: cfg.DR.PairPeer, PeerAddresses: map[string][]string{}}
	for _, p := range cfg.Peers {
		self.PeerAddresses[p.Name] = p.Addresses
	}
	return cluster.Build(self, pl.States(), time.Now())
}

// --- Page API, read side (api.Backend); the changes are in actions.go ---

// View is the Overview page: the combined view, the last 14 observer comparisons and how this daemon runs.
func (d *daemon) View() any {
	v := d.buildView()
	return map[string]any{"view": v, "gate": readGate(d.st.Dir(), 14), "info": map[string]any{"this_server": v.ThisServer, "version": version,
		"started_at": d.start.UTC(), "ram_mode": d.ramMode, "restored_from": d.restored()}}
}

// restored is the saved version the daemon runs on because config.json was not valid ("" = config.json itself).
func (d *daemon) restored() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.restoredFrom
}

// PeerReport is what a paired server gets for `v1 status`: this server's own readings with 24 hours of power history,
// and whether it reaches its own peers. Readings it got from other peers are never passed on.
func (d *daemon) PeerReport() any {
	d.mu.RLock()
	cfg, p, pl, dr := d.cfg, d.p, d.pl, d.dr
	d.mu.RUnlock()
	now := time.Now()
	power := map[string][]model.PowerSample{}
	servers := map[string]bool{}
	for _, t := range cfg.Targets {
		servers[t.Server] = true
	}
	for s := range servers {
		if ps, err := d.st.Power(s, now.Add(-24*time.Hour)); err == nil && len(ps) > 0 {
			power[s] = ps
		}
	}
	return cluster.Report{Schema: cluster.ReportSchema, Server: cfg.ThisServer, Version: version, GeneratedAt: now.UTC(),
		StartedAt: d.start.UTC(), Config: d.public(), Targets: p.Snapshot(), Power: power, DR: dr, Peers: pl.Links()}
}

// Power returns the power history of one server: our own samples if we have any, else the peer with the most samples.
func (d *daemon) Power(server string, since time.Time) ([]model.PowerSample, error) {
	ps, err := d.st.Power(server, since)
	if err == nil && len(ps) > 0 {
		return ps, nil
	}
	d.mu.RLock()
	pl := d.pl
	d.mu.RUnlock()
	var best []model.PowerSample // recorded by a peer (it polls that server's BMC)
	for _, s := range pl.States() {
		if s.Report == nil {
			continue
		}
		// shift the peer's times by the difference between its clock and ours, or the graph would be off
		offset := s.FetchedAt.Sub(s.Report.GeneratedAt)
		var got []model.PowerSample
		for _, p := range s.Report.Power[server] {
			p.T = p.T.Add(offset)
			if !p.T.Before(since) {
				got = append(got, p)
			}
		}
		if len(got) > len(best) {
			best = got
		}
	}
	sort.Slice(best, func(i, j int) bool { return best[i].T.Before(best[j].T) })
	if best == nil {
		best = []model.PowerSample{}
	}
	return best, err
}

// dirUsable never creates the data dir: before the array starts, /mnt/<pool> is an empty RAM directory
// and creating anything there would hide under the pool mount. The dir (ideally its own dataset) must exist.
func dirUsable(dir string) bool {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".probe")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}
