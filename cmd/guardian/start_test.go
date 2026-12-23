// Tests of the running daemon and of `guardian status`, on the real socket path: only as root, in a throwaway container.

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func needsContainer(t *testing.T) {
	if _, err := os.Stat("/etc/unraid-version"); os.Getuid() != 0 || err == nil {
		t.Skip("needs root, and never runs on an Unraid server")
	}
	if _, err := os.Stat(sockPath); err == nil {
		t.Skip("a daemon is running here")
	}
}

// The first request may come the moment the socket is there. Many callers try during many starts; none may be cut off
// (a crash inside the daemon ends the connection without an answer). The old gap was only microseconds wide: with the old
// order this fails for sure only when a short sleep is put between opening the socket and startRun.
func TestFirstRequestFindsARunningDaemon(t *testing.T) {
	needsContainer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	_, b := parsed(t, testConfig("https://127.0.0.1:1"))
	os.WriteFile(path, b, 0o600)
	var cut, answered atomic.Int32
	for round := 0; round < 15; round++ {
		done := make(chan int)
		go func() { done <- runDaemon(path, filepath.Join(dir, "data"), time.Hour, time.Hour) }()
		var wg sync.WaitGroup
		stopAt := time.Now().Add(3 * time.Second)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(stopAt) {
					c, err := net.Dial("unix", sockPath)
					if err != nil {
						continue // not there yet
					}
					io.WriteString(c, "GET /v1/status HTTP/1.0\r\n\r\n")
					r, _ := io.ReadAll(c)
					c.Close()
					if len(r) == 0 {
						cut.Add(1)
					} else {
						answered.Add(1)
					}
					return
				}
			}()
		}
		wg.Wait()
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		if rc := <-done; rc != 0 {
			t.Fatalf("daemon exit %d", rc)
		}
	}
	if cut.Load() > 0 || answered.Load() == 0 {
		t.Fatalf("%d requests without an answer, %d answered", cut.Load(), answered.Load())
	}
}

// A script that calls `guardian status` must be able to see that it failed.
func TestStatusCommandReportsAnError(t *testing.T) {
	needsContainer(t)
	for code, want := range map[int]int{http.StatusOK: 0, http.StatusInternalServerError: 1} {
		l, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })}
		go srv.Serve(l)
		if rc := getSocket("/v1/status", io.Discard); rc != want {
			t.Errorf("HTTP %d: exit %d, want %d", code, rc, want)
		}
		srv.Shutdown(context.Background())
		os.Remove(sockPath)
	}
	if rc := getSocket("/v1/status", io.Discard); rc != 1 {
		t.Errorf("no daemon: exit %d", rc)
	}
}
