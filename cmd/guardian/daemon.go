package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/H0m3Lab/guardian/internal/api"
	"github.com/H0m3Lab/guardian/internal/cluster"
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/dr"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/peer"
	"github.com/H0m3Lab/guardian/internal/poller"
	"github.com/H0m3Lab/guardian/internal/store"
)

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
	lastGate     time.Time
	sbPath       string // the Stackbrief file last written (removed when the integration is switched off)
}

func runDaemon(cfgPath, dataOverride string, observeEvery, peerEvery time.Duration) int {
	log.SetFlags(log.LstdFlags)
	pluginDir := filepath.Dir(cfgPath)
	versions := config.Versions{Dir: filepath.Join(pluginDir, "versions")}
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
	// raw (unredacted) DR output left by a killed runner: removed once no local DR action holds the lock (review r2)
	if l, _, err := drLock(cfg).Current(); err == nil && (l == nil || l.Pid == 0) {
		if raws, _ := filepath.Glob(filepath.Join(drRAMLogDir, "*.raw")); len(raws) > 0 {
			for _, r := range raws {
				_ = os.Remove(r)
			}
		}
	}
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
	if err := peer.EnsureKey(d.peerPaths, cfg.ThisServer); err != nil {
		log.Printf("peer key: %v (pairing unavailable)", err)
	}
	var snap []model.TargetStatus
	_ = st.ReadJSON("targets.json", &snap)
	for _, g := range readGate(st.Dir(), 1) { // never record the same standby-check run twice (restarts)
		d.lastGate = g.Agreement.CheckAt
	}
	st.PrunePower(time.Now())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	l, err := api.Listen(sockPath)
	if err != nil {
		log.Printf("socket: %v", err)
		return 1
	}
	srv := &http.Server{Handler: api.Handler(d), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(l) }()

	d.ctx = ctx
	d.startRun(ctx, snap)
	go d.housekeeping(ctx)
	go d.observerLoop(ctx)

	log.Printf("guardian %s started as %s, %d target(s), %d peer(s), data in %s", version, cfg.ThisServer, len(cfg.Targets), len(cfg.Peers), dataDir)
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
	p := poller.New(cfg, d.pluginDir, func(server string, s model.PowerSample) {
		if err := d.st.AppendPower(server, s); err != nil {
			log.Printf("power history: %v", err)
		}
	})
	p.Restore(restore)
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
func (d *daemon) apply(ctx context.Context, cfg *config.Config) {
	d.applyMu.Lock() // one at a time: two at once would leave a poller running for ever
	defer d.applyMu.Unlock()
	d.stopRun()
	d.mu.RLock()
	snap := d.p.Snapshot()
	oldSB := d.cfg.Stackbrief
	d.mu.RUnlock()
	d.mu.Lock()
	d.cfg, d.restoredFrom = cfg, ""
	d.mu.Unlock()
	if oldSB.Path != "" && (!cfg.Stackbrief.Enabled || cfg.Stackbrief.Path != oldSB.Path) {
		removeSummary(oldSB.Path)
	}
	d.startRun(ctx, snap)
	go d.collectDR(ctx)
}

func (d *daemon) config() *config.Config {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg
}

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
		case <-day.C:
			d.st.PrunePower(time.Now())
		}
	}
}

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

func (d *daemon) collectDR(ctx context.Context) {
	cfg := d.config()
	if !cfg.DR.Enabled {
		d.mu.Lock()
		d.dr = nil
		d.mu.Unlock()
		return
	}
	s := drobs.Settings{ScriptsDir: cfg.DR.ScriptsDir, DRDir: drDir(cfg), CronFile: cfg.DR.CronFile,
		PoolAllowed: !d.ramMode, ManagedMark: peer.ManagedMark}
	f := drobs.Collect(ctx, s, drobs.ExecRunner{Timeout: 15 * time.Second}, time.Now())
	f.AllowStandbyContainers = cfg.DR.AllowStandbyContainers
	d.mu.Lock()
	d.dr = f
	d.mu.Unlock()
	if v := d.buildView(); v.Pair != nil && v.Pair.Agreement != nil && v.Pair.Agreement.CheckAt.After(d.lastGate) {
		d.lastGate = v.Pair.Agreement.CheckAt
		rec := map[string]any{"recorded_at": time.Now().UTC(), "agreement": v.Pair.Agreement, "pair_state": v.Pair.State, "server": cfg.ThisServer}
		if err := d.st.AppendLine("gate.jsonl", rec, 1<<20); err != nil {
			log.Printf("gate record: %v", err)
		}
	}
}

func (d *daemon) credSet(name string) bool {
	set, _ := config.CredentialInfo(d.pluginDir, name)
	return set
}

func (d *daemon) public() cluster.PublicConfig {
	d.mu.RLock()
	cfg, restored := d.cfg, d.restoredFrom
	d.mu.RUnlock()
	return cluster.Public(cfg, d.credSet, restored)
}

func (d *daemon) buildView() cluster.View {
	d.mu.RLock()
	cfg, p, pl, dr := d.cfg, d.p, d.pl, d.dr
	d.mu.RUnlock()
	self := cluster.Self{Name: cfg.ThisServer, Version: version, Config: d.public(), Targets: p.Snapshot(),
		StaleLimit: cfg.StaleLimit(), DR: dr, AllowStandbyContainers: cfg.DR.AllowStandbyContainers,
		PairPeer: cfg.DR.PairPeer, PeerAddresses: map[string][]string{}}
	for _, p := range cfg.Peers {
		self.PeerAddresses[p.Name] = p.Addresses
	}
	return cluster.Build(self, pl.States(), time.Now())
}

// ---- api.Backend ----

func (d *daemon) View() any {
	v := d.buildView()
	return map[string]any{"view": v, "gate": readGate(d.st.Dir(), 14), "info": map[string]any{"this_server": v.ThisServer, "version": version,
		"started_at": d.start.UTC(), "ram_mode": d.ramMode, "restored_from": d.restoredFrom}}
}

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
