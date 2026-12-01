//go:build !windows

package tun

import (
	"errors"

	"golang.org/x/sys/unix"
)

// lx/040: Accept errors that say "no resources right now" while the listener
// itself stays usable.
func transientAcceptError(err error) bool {
	return errors.Is(err, unix.EMFILE) ||
		errors.Is(err, unix.ENFILE) ||
		errors.Is(err, unix.ENOBUFS) ||
		errors.Is(err, unix.ENOMEM) ||
		errors.Is(err, unix.ECONNABORTED)
}
