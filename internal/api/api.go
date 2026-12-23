// Package api serves the daemon's JSON over a root-only unix socket. The Unraid pages' PHP proxy (behind the Unraid
// login and CSRF check) and this program's own commands (peer-api, status, pairing) are the clients. Reads are GET; the
// few changes the pages can make are POST with a small JSON body to fixed action names.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// --- Errors and the daemon's side of the API ---

// UserError is a validation problem the page may show as is (it never contains secrets).
type UserError struct{ Msg string }

func (e UserError) Error() string { return e.Msg }

// Userf makes an error whose text is shown on the page. Never put a secret or a raw system error with one in it.
func Userf(msg string) error { return UserError{Msg: msg} }

// Backend is what the daemon provides (cmd/guardian daemon.go, actions.go, drdaemon.go); the tests use a fake one.
// DRLog's id comes straight from the URL: the backend must check it.
type Backend interface {
	View() any
	Power(server string, since time.Time) ([]model.PowerSample, error)
	PeerReport() any
	OwnConfig() any
	Pairing() (any, error)
	Versions() (any, error)
	Export() (any, error)
	// Post runs one allowlisted action with a JSON body.
	Post(action string, body []byte) (any, error)
	DRView() any
	DRLog(id string) (any, error)
}

// Actions the Settings page may POST.
var Actions = map[string]bool{
	"config": true, "credential": true, "peer-preview": true, "peer-add": true, "peer-remove": true,
	"import-preview": true, "import-apply": true, "restore": true,
	"dr-prepare": true, "dr-start": true, // M3a DR actions (enum body built by the PHP proxy; daemon re-checks all)
	"schedule-on": true, "schedule-off": true, "schedule-pause": true, "schedule-resume": true, // M3b schedule switch
}

// maxBody is the most bytes one POST may carry (256 KB); a settings file is far smaller.
const maxBody = 256 << 10

// --- Routes: every path and what it accepts ---

// Handler builds the routes. There is no login here: the socket is only open to root (Listen), and the browser side is
// checked before it (Unraid's login and CSRF token, include/api.php).
func Handler(b Backend) http.Handler {
	mux := http.NewServeMux()
	// Stops a read path from being used for changes. Proven: api_test.go TestReadsAreGETOnly.
	get := func(path string, f func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			f(w, r)
		})
	}
	get("/v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.View()) })
	get("/v1/peer-report", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.PeerReport()) })
	get("/v1/config", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.OwnConfig()) })
	get("/v1/dr", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.DRView()) })
	get("/v1/dr/log", func(w http.ResponseWriter, r *http.Request) {
		reply(w, "dr log", func() (any, error) { return b.DRLog(r.URL.Query().Get("id")) })
	})
	get("/v1/power", func(w http.ResponseWriter, r *http.Request) {
		// a missing, bad or too large number of hours becomes one day; the history holds 7 days
		h, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		if h <= 0 || h > 24*7 {
			h = 24
		}
		ps, err := b.Power(r.URL.Query().Get("server"), time.Now().Add(-time.Duration(h)*time.Hour))
		if err != nil {
			http.Error(w, "power history unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"server": r.URL.Query().Get("server"), "samples": ps})
	})
	for path, f := range map[string]func() (any, error){"/v1/pairing": b.Pairing, "/v1/versions": b.Versions, "/v1/export": b.Export} {
		f := f
		get(path, func(w http.ResponseWriter, r *http.Request) { reply(w, path, f) })
	}
	// Stops a link or image from triggering a change (POST only), any action not on the list, and oversized bodies. A
	// refused request never reaches the backend. Proven: api_test.go TestActionsArePOSTOnlyAllowlistedAndLimited.
	mux.HandleFunc("/v1/action/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		action := r.URL.Path[len("/v1/action/"):]
		if !Actions[action] {
			http.Error(w, "unknown action", http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(body) > maxBody {
			writeErr(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		reply(w, action, func() (any, error) { return b.Post(action, body) })
	})
	return mux
}

// --- Replies ---

// reply sends f's result. Only a UserError's own text reaches the page; any other error goes to the log, because it can
// hold paths or command output (the general text: untested).
func reply(w http.ResponseWriter, what string, f func() (any, error)) {
	v, err := f()
	if err != nil {
		var ue UserError
		if errors.As(err, &ue) {
			writeErr(w, http.StatusBadRequest, ue.Msg)
			return
		}
		log.Printf("%s: %v", what, err)
		writeErr(w, http.StatusInternalServerError, "failed; see /var/log/guardian.log")
		return
	}
	writeJSON(w, v)
}

// writeErr sends {"error": msg}. no-store here and below: these replies must not stay in a browser cache.
func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	_ = enc.Encode(v)
}

// --- Socket ---

// Listen opens the unix socket with mode 0600 (root only).
// A socket file left by a killed daemon is removed first. The umask is set before the file is made, so there is no
// moment in which another user could connect. Proven: api_test.go TestSocketIsRootOnly (the final mode; the short
// moment before chmod: untested).
func Listen(path string) (net.Listener, error) {
	_ = os.Remove(path)
	old := syscallUmask(0o177)
	l, err := net.Listen("unix", path)
	syscallUmask(old)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}
