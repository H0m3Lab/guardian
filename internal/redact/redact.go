// Package redact keeps secrets out of error text while preserving the error chain for errors.Is/As.
//
// Used by the redfish and ipmi clients, whose errors can repeat a URL or login. The caller gives the exact secret; other
// spellings of it (URL-encoded, base64) are not found. DR output has its own filter (internal/dr Redactor).
package redact

import "strings"

// scrubbed prints the cleaned text but still unwraps to the original error. Print only the outer error: the unwrapped
// one holds the secret.
type scrubbed struct {
	msg string
	err error
}

func (s *scrubbed) Error() string { return s.msg }
func (s *scrubbed) Unwrap() error { return s.err }

// Err returns err with every occurrence of secret replaced by "***" in its text.
// errors.Is/As still see the original chain; only the printable text changes.
// Stops a BMC password from reaching the log, the page or a peer through an error text.
// Proven: redact_test.go TestErrHidesSecretKeepsChain.
func Err(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, secret) {
		return err
	}
	return &scrubbed{msg: strings.ReplaceAll(msg, secret, "***"), err: err}
}
