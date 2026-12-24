package tun

// lx: the zero-window probes of the go stack had no end. A peer that vanished
// with its receive window closed was probed once a minute for ever: the
// connection, its socket on the other side of a splice and the memory of its
// unsent data stayed until the stack stopped, and in a tunnel every probe
// started the handshakes with the dead peer again. The other timers of the
// stack do give up: a retransmission after 8 attempts, a keepalive after 9.
//
// A peer that is alive answers a probe with an ACK however long its window
// stays closed, and any segment from it starts the count again (RFC 1122
// 4.2.2.17), so a slow or paused reader is never cut. The limit is the one of
// Linux (tcp_retries2) and of gVisor: 8 to 15 minutes of silence, by how rare
// the probes had become while the peer was there. sing-box-lx SPEC 205.

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

// goPersistProbeLimit is how many probes in a row may stay unanswered. A
// variable for the tests.
var goPersistProbeLimit = uint8(15)

type goPersistSilence struct {
	unanswered uint8
	probedAt   int64
}

// persistGiveUp is asked before the next probe. It reports whether the peer
// has left too many of them unanswered; the connection is gone then.
func (e *goEngine) persistGiveUp(conn *GoConn, now int64) bool {
	silence := &conn.persistSilence
	if conn.lastActivity >= silence.probedAt {
		silence.unanswered = 0
	}
	if silence.unanswered >= goPersistProbeLimit {
		e.sendReset(conn)
		e.detachConn(conn, E.Cause(syscall.ETIMEDOUT, "go: zero window probe limit"), goDeathImmediate)
		return true
	}
	silence.unanswered++
	silence.probedAt = now
	return false
}
