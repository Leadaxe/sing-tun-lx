package tun

import (
	"errors"

	"golang.org/x/sys/windows"
)

// lx/040: Accept errors that say "no resources right now" while the listener
// itself stays usable.
func transientAcceptError(err error) bool {
	return errors.Is(err, windows.WSAEMFILE) ||
		errors.Is(err, windows.WSAENOBUFS) ||
		errors.Is(err, windows.WSAECONNABORTED)
}
