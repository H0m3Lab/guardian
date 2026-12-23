//go:build unix

// The umask call, in its own file because it exists only on Unix. Used by Listen (api.go) while the socket is made.

package api

import "syscall"

func syscallUmask(m int) int { return syscall.Umask(m) }
