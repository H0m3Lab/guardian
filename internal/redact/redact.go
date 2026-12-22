// Package redact keeps secrets out of error text while preserving the error chain for errors.Is/As.
package redact

import "strings"

type scrubbed struct {
	msg string
	err error
}

func (s *scrubbed) Error() string { return s.msg }
func (s *scrubbed) Unwrap() error { return s.err }

// Err returns err with every occurrence of secret replaced by "***" in its text.
// errors.Is/As still see the original chain; only the printable text changes.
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
