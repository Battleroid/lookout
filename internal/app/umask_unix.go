//go:build unix

package app

import "syscall"

// restrictUmask makes files this process creates owner-only, so the database
// and its -wal and -shm files are 0600.
func restrictUmask() { syscall.Umask(0o077) }
