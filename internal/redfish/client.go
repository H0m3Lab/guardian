// Package redfish is a strictly read-only Redfish client: its transport refuses every method except GET.
//
// Called by internal/poller. client.go holds the request path and its safety checks, collect.go turns the answers into
// status items. Everything the BMC answers is untrusted, including the links to follow.
package redfish

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	pathpkg "path"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/redact"
)

// ErrNotGET is returned when anything tries to send a non-GET request through this client.
var ErrNotGET = errors.New("redfish: read-only client refuses non-GET request")

// getOnly wraps a RoundTripper and refuses every non-GET request before it leaves the process.
// Stops a coding mistake from changing or restarting a server. Proven: client_test.go TestTransportRefusesNonGET
type getOnly struct{ next http.RoundTripper }

func (g getOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet {
		return nil, ErrNotGET
	}
	return g.next.RoundTrip(r)
}

// Client talks to one BMC with one account (basic login on every request, no session kept on the BMC).
type Client struct {
	base    *url.URL
	user    string
	pass    string
	http    *http.Client
	Timeout time.Duration
}

// New builds a client for base (https://host[:port]). BMCs use self-signed certificates, so
// certificate verification is off; the client only ever reads.
// pinSHA256 (lowercase hex) pins the BMC leaf certificate; empty = accept any (self-signed) certificate.
func New(base, user, pass, pinSHA256 string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("redfish: bad base url")
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsConfig(pinSHA256),
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
	}
	return &Client{
		base: u, user: user, pass: pass,
		http: &http.Client{Transport: getOnly{tr}, Timeout: 45 * time.Second,
			// never follow a redirect: it could send the BMC password to another host, past the pinned certificate.
			// Proven: client_test.go TestRedirectNotFollowed
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Timeout: 45 * time.Second,
	}, nil
}

// Get fetches path (an absolute Redfish path like /redfish/v1/Systems) into v.
// Any status other than 200 comes back as an HTTPError. Errors never hold the password.
func (c *Client) Get(ctx context.Context, path string, v any) error {
	// links come from the BMC's own answers, so they are untrusted. Proven: client_test.go TestPathStaysInRedfish
	p, q, _ := strings.Cut(path, "?")
	if clean := pathpkg.Clean(p); !strings.HasPrefix(clean+"/", "/redfish/") || strings.TrimSuffix(p, "/") != clean || strings.ContainsAny(p, "\\%") {
		return fmt.Errorf("redfish: refusing path outside /redfish/")
	}
	u := *c.base
	u.Path = p
	u.RawQuery = q
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return scrub(err, c.pass)
	}
	defer resp.Body.Close()
	// a broken or hostile BMC must not fill the memory (untested)
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return scrub(err, c.pass)
	}
	if len(body) > maxBody {
		return errors.New("redfish: answer too large")
	}
	if resp.StatusCode != http.StatusOK {
		return &HTTPError{Code: resp.StatusCode, Path: p}
	}
	return json.Unmarshal(body, v)
}

// maxBody is the largest answer accepted: 8 MiB.
const maxBody = 8 << 20

// HTTPError is an answer with a status other than 200. It names the path only: no host, no password.
type HTTPError struct {
	Code int
	Path string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("redfish: %s returned HTTP %d", e.Path, e.Code)
}

// scrub makes sure no error message can carry the password (e.g. inside a URL).
// Proven: client_test.go TestErrorsNeverContainPassword
func scrub(err error, secret string) error { return redact.Err(err, secret) }

// Common Redfish shapes (only the fields we read).
type Status struct {
	Health       string `json:"Health"`
	HealthRollup string `json:"HealthRollup"`
	State        string `json:"State"`
}

// Link points to another Redfish resource. The BMC chooses the text, so Get checks it before use.
type Link struct {
	ID string `json:"@odata.id"`
}

// Collection is a Redfish list: only the links to its members.
type Collection struct {
	Members []Link `json:"Members"`
}

// ErrPinMismatch: the BMC presented a certificate other than the pinned one. No credentials were sent.
var ErrPinMismatch = errors.New("redfish: BMC certificate does not match the pinned fingerprint")

// tlsConfig: BMCs use self-signed certificates, so chain verification is off; when a pin is configured the
// leaf certificate must match it, checked during the handshake (before the request carries Authorization).
// Stops another machine on the BMC's address from collecting the password. Proven: pin_test.go TestPinnedCertificate
func tlsConfig(pin string) *tls.Config {
	c := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // see comment
	if pin != "" {
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPinMismatch
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != pin {
				return ErrPinMismatch
			}
			return nil
		}
	}
	return c
}
