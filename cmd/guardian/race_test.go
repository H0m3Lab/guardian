// Meant for `go test -race`: a settings change while the page asks for the evidence and the status.

package main

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/peer"
	"github.com/H0m3Lab/guardian/internal/store"
)

func TestSettingsChangeWhileThePageReads(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	conf := func() *config.Config {
		c, _ := parsed(t, testConfig("https://127.0.0.1:1"))
		c.DR.EvidenceTarget = "bmc"
		return c
	}
	d := &daemon{cfg: conf(), pluginDir: dir, peerPaths: peer.DefaultPaths(dir), st: st, peerEvery: time.Minute, restoredFrom: "v1",
		versions: config.Versions{Dir: filepath.Join(dir, "versions")}}
	d.startRun(t.Context(), nil)
	defer d.stopRun()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			d.evidence(context.Background(), false, "")
			d.View()
			d.OwnConfig()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			d.apply(t.Context(), conf())
		}
	}()
	wg.Wait()
}
