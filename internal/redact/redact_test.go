// Test for Err: the secret is gone from the text, and errors.Is still works.

package redact

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

var errBase = errors.New("base failure")

func TestErrHidesSecretKeepsChain(t *testing.T) {
	const secret = "fake-test-secret-0001" // guard:allow (test fixture, not a credential)
	e := Err(fmt.Errorf("dial https://reader:%s@bmc: %w", secret, errBase), secret)
	if strings.Contains(e.Error(), secret) {
		t.Fatalf("secret in %q", e.Error())
	}
	if !errors.Is(e, errBase) {
		t.Fatal("error chain lost")
	}
	if Err(errBase, secret) != errBase || Err(nil, secret) != nil {
		t.Fatal("unrelated errors must pass through unchanged")
	}
}
