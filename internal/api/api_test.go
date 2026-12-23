// Tests for the API routes with a fake backend: methods, the action list, the size limit, and the socket's mode.

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// canary is a made-up secret that must not show up in a reply.
const canary = "CANARY-7d2e-not-a-real-secret"

// fakeSrc is the fake backend. It counts the actions that reach it and refuses a body that contains "bad".
type fakeSrc struct{ posted []string }

func (fakeSrc) View() any {
	return []model.ServerStatus{{Server: "a", State: model.Unreachable, Targets: []model.TargetStatus{{TargetID: "t", Error: "redfish: /redfish/v1/Systems returned HTTP 401"}}}}
}
func (fakeSrc) Power(string, time.Time) ([]model.PowerSample, error) { return nil, nil }
func (fakeSrc) PeerReport() any                                      { return map[string]any{"schema": 1} }
func (fakeSrc) OwnConfig() any                                       { return map[string]any{"config": map[string]any{}} }
func (fakeSrc) Pairing() (any, error)                                { return map[string]any{}, nil }
func (fakeSrc) Versions() (any, error)                               { return map[string]any{}, nil }
func (fakeSrc) Export() (any, error)                                 { return map[string]any{}, nil }
func (f *fakeSrc) Post(a string, b []byte) (any, error) {
	f.posted = append(f.posted, a)
	if strings.Contains(string(b), "bad") {
		return nil, Userf("bad input")
	}
	return map[string]any{"ok": true}, nil
}
func (f *fakeSrc) DRView() any                  { return map[string]any{"runs": []any{}} }
func (f *fakeSrc) DRLog(id string) (any, error) { return nil, Userf("bad id") }

func TestReadsAreGETOnly(t *testing.T) {
	h := Handler(&fakeSrc{})
	for _, path := range []string{"/v1/status", "/v1/config", "/v1/peer-report", "/v1/export", "/v1/versions", "/v1/pairing"} {
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(m, path, strings.NewReader("{}")))
			if rr.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s returned %d", m, path, rr.Code)
			}
		}
	}
}

func TestActionsArePOSTOnlyAllowlistedAndLimited(t *testing.T) {
	f := &fakeSrc{}
	h := Handler(f)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/action/config", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET action: %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/action/run-promote", strings.NewReader("{}")))
	if rr.Code != http.StatusNotFound {
		t.Errorf("unknown action: %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/action/config", strings.NewReader(strings.Repeat("x", maxBody+1))))
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/action/config", strings.NewReader(`{"x":"bad"}`)))
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "bad input") {
		t.Errorf("user error: %d %s", rr.Code, rr.Body.String())
	}
	if len(f.posted) != 1 {
		t.Errorf("backend called %d times (refused requests must not reach it)", len(f.posted))
	}
}

// Looks for the canary and the word "password" in the status reply. The fake backend never holds the canary, so this
// only shows that the API itself adds nothing; it does not test the real daemon's data.
func TestStatusCarriesNoSecret(t *testing.T) {
	rr := httptest.NewRecorder()
	Handler(&fakeSrc{}).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	b, _ := io.ReadAll(rr.Body)
	if strings.Contains(string(b), canary) || strings.Contains(strings.ToLower(string(b)), "password") {
		t.Fatalf("status leaks secret material: %s", b)
	}
}

func TestSocketIsRootOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.sock")
	l, err := Listen(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}
}
