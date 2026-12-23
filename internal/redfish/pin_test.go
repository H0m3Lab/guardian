// Tests the certificate pin: the right one connects, a wrong one stops the handshake before the password is sent.

package redfish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPinnedCertificate(t *testing.T) {
	sawAuth := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		w.Write([]byte(`{"Members":[]}`))
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(sum[:])

	c, _ := New(srv.URL, "reader", "fake-test-secret-0001", good)
	if err := c.Get(context.Background(), "/redfish/v1/Systems", &Collection{}); err != nil {
		t.Fatalf("matching pin refused: %v", err)
	}

	sawAuth = false
	bad, _ := New(srv.URL, "reader", "fake-test-secret-0001", "00"+good[2:])
	err := bad.Get(context.Background(), "/redfish/v1/Systems", &Collection{})
	if err == nil || !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("mismatching pin accepted: %v", err)
	}
	if sawAuth {
		t.Fatal("credentials reached a server with the wrong certificate")
	}
}
