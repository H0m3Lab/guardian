//go:build unix

package api

import "syscall"

func syscallUmask(m int) int { return syscall.Umask(m) }
