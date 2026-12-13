package tun

// lx: a spliced TCP connection waits for the second direction without a
// limit once the first one has finished cleanly. When the application closed
// and the remote stays open and silent (or the other way round), the socket,
// its descriptor and the GoConn are held until the stack stops: the go stack
// keepalive fires after two hours only, and the orphaned FIN_WAIT_2 timeout
// needs a user Close that a spliced connection never gets.
//
// Once either direction has finished, close the connection after
// SpliceHalfCloseIdleTimeout without a byte moved through the socket and
// without the application acknowledging data it was sent. A byte starts the
// count again. If the application finished first, it is sent a FIN as if
// the remote had finished too; otherwise it gets a reset. The socket is
// closed either way. The timer is a node of the engine wheel; no goroutine
// is added. sing-box-lx SPEC 186 (TCP_HALF_CLOSE_IDLE_TIMEOUT).

import (
	"net"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// SpliceHalfCloseIdleTimeout is the idle limit of a half-closed spliced
// connection. sing-box keeps it equal to its own limit of copied connections
// (route.lxHalfCloseIdleTimeout); zero or less turns the limit off. Read once,
// when a connection gets half-closed.
var SpliceHalfCloseIdleTimeout = 2 * time.Minute

// goSpliceIdleSettle is the first check after arming. Activity by delivery is
// a snapshot of the application-acknowledged offset at each check, not a
// record per ACK, so the acknowledgements of the tail and the FIN that come
// right after the half-close would otherwise count as activity at the check
// one limit later and double the limit. The early check takes them in at
// once; it never brings the close forward.
const goSpliceIdleSettle = int64(time.Second)

var errGoSpliceHalfCloseIdle = E.Cause(net.ErrClosed, "go: half-closed connection idle")

type goSpliceIdle struct {
	node        goWheelNode
	last        int64
	acked       uint64
	timeout     int64
	uploadFirst bool
}

func (e *goEngine) spliceIdleArm(conn *GoConn) {
	splice := conn.splice
	timeout := SpliceHalfCloseIdleTimeout
	if splice == nil || splice.idle != nil || timeout <= 0 {
		return
	}
	now := e.coarseTime.Load()
	idle := &goSpliceIdle{
		last:        now,
		acked:       conn.sendUnacked.Load(),
		timeout:     int64(timeout),
		uploadFirst: splice.uploadClosed,
	}
	idle.node.expire = func(now int64) { e.spliceIdleExpire(conn, splice, now) }
	touch := func(int64) { idle.last = e.coarseTime.Load() }
	splice.options.ReadCounters = goAppendCounter(splice.options.ReadCounters, touch)
	splice.options.WriteCounters = goAppendCounter(splice.options.WriteCounters, touch)
	splice.idle = idle
	e.wheel.schedule(&idle.node, now+min(goSpliceIdleSettle, idle.timeout/4))
}

// goAppendCounter never writes into the array of the caller: the lists come
// from sing-box and may share it with its own counters.
func goAppendCounter(counters []N.CountFunc, counter N.CountFunc) []N.CountFunc {
	return append(counters[:len(counters):len(counters)], counter)
}

func (e *goEngine) spliceIdleExpire(conn *GoConn, splice *goSpliceStream, now int64) {
	idle := splice.idle
	if conn.splice != splice || idle == nil {
		return
	}
	acked := conn.sendUnacked.Load()
	if acked != idle.acked {
		idle.acked = acked
		idle.last = now
	}
	deadline := idle.last + idle.timeout
	if deadline > now {
		e.wheel.schedule(&idle.node, deadline)
		return
	}
	if e.spliceIdleDrain(conn, splice) {
		return
	}
	finished, waiting := "upload", "download"
	if !idle.uploadFirst {
		finished, waiting = "download", "upload"
	}
	e.stack.logger.Debug("go: connection ", finished, " finished, ", waiting, " idle for ", time.Duration(idle.timeout), ": closing ", conn.peer, " => ", conn.local)
	e.spliceIdleClose(conn, splice)
}

// spliceIdleDrain reads what reached the socket after the last read event
// before a FIN could go out: data there is activity, an EOF there is a normal
// finish. It reports whether the limit was pushed back or the splice is gone.
func (e *goEngine) spliceIdleDrain(conn *GoConn, splice *goSpliceStream) bool {
	if !splice.idle.uploadFirst || splice.downloadClosed || splice.readStalled || conn.dead {
		return false
	}
	last := splice.idle.last
	e.spliceReadPeer(conn)
	if conn.splice != splice {
		return true
	}
	if splice.idle.last == last && !splice.downloadClosed {
		return false
	}
	splice.idle.last = e.coarseTime.Load()
	e.wheel.schedule(&splice.idle.node, splice.idle.last+splice.idle.timeout)
	return true
}

// spliceIdleClose sends the application a FIN only when it got everything the
// remote sent: nothing can wait in the socket and nothing is left unsent. A
// read stalled on a full transmit buffer may leave data in the socket, so that
// gets a reset, as does a tail the FIN would have to wait behind.
func (e *goEngine) spliceIdleClose(conn *GoConn, splice *goSpliceStream) {
	if splice.idle.uploadFirst && !splice.downloadClosed && !conn.dead && !splice.readStalled {
		splice.downloadClosed = true
		conn.finPending = true
		e.maybeSendFin(conn)
		if conn.finSent {
			e.spliceMaybeFinish(conn)
			return
		}
	}
	e.abortConn(conn, errGoSpliceHalfCloseIdle)
}

func (e *goEngine) spliceIdleStop(splice *goSpliceStream) {
	if splice.idle != nil {
		e.wheel.cancel(&splice.idle.node)
	}
}
