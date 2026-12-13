//go:build linux && !android

package tun

// lx: tests of the idle limit of a half-closed spliced connection
// (stack_go_splice_idle.go, sing-box-lx SPEC 186). They need the kernel TUN
// fixture, so root: go test -exec sudo -run 'TestGoSpliceHalfClose|TestGoHalfCloseRouteParity'.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

type idleSplice struct {
	client     *net.TCPConn
	peer       *net.TCPConn
	closed     chan error
	closeCount atomic.Int32
	closedAt   atomic.Int64
	upload     atomic.Int64
	download   atomic.Int64
	readBase   []N.CountFunc
	writeBase  []N.CountFunc
}

// setSpliceIdleTimeout must run before the fixture is created: its restore
// then runs after the stack has stopped.
func setSpliceIdleTimeout(t *testing.T, timeout time.Duration) {
	t.Helper()
	previous := SpliceHalfCloseIdleTimeout
	SpliceHalfCloseIdleTimeout = timeout
	t.Cleanup(func() { SpliceHalfCloseIdleTimeout = previous })
}

func newIdleSplice(t *testing.T, fixture *kernelStackFixture, prepare ...func(*GoConn)) *idleSplice {
	t.Helper()
	client, conn := fixture.pair(t, false)
	for _, function := range prepare {
		function(conn)
	}
	client.SetDeadline(time.Now().Add(30 * time.Second))
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { remote.Close() })
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	peer.SetDeadline(time.Now().Add(30 * time.Second))
	s := &idleSplice{client: client, peer: peer, closed: make(chan error, 4)}
	// Spare capacity on purpose: the limit must not append its counter into
	// the array of the caller (sing-box passes lists shared with its own
	// traffic counters).
	s.readBase = make([]N.CountFunc, 1, 8)
	s.readBase[0] = func(n int64) { s.upload.Add(n) }
	s.writeBase = make([]N.CountFunc, 1, 8)
	s.writeBase[0] = func(n int64) { s.download.Add(n) }
	spliced := conn.Splice(&kernelSocket{TCPConn: remote}, SpliceOptions{
		ReadCounters:  s.readBase[:1],
		WriteCounters: s.writeBase[:1],
		OnClose: func(err error) {
			s.closedAt.Store(time.Now().UnixNano())
			s.closeCount.Add(1)
			s.closed <- err
		},
	})
	if !spliced {
		t.Fatal("splice refused")
	}
	return s
}

func (s *idleSplice) waitClose(t *testing.T, within time.Duration) (error, time.Time) {
	t.Helper()
	select {
	case err := <-s.closed:
		return err, time.Unix(0, s.closedAt.Load())
	case <-time.After(within):
		t.Fatalf("splice not closed within %v", within)
		return nil, time.Time{}
	}
}

func (s *idleSplice) checkCounterArrays(t *testing.T) {
	t.Helper()
	for index, counter := range s.readBase[1:cap(s.readBase)] {
		if counter != nil {
			t.Fatalf("idle limit wrote into the read counter array of the caller at %d", index+1)
		}
	}
	for index, counter := range s.writeBase[1:cap(s.writeBase)] {
		if counter != nil {
			t.Fatalf("idle limit wrote into the write counter array of the caller at %d", index+1)
		}
	}
}

func kernelTCPState(t *testing.T, conn *net.TCPConn) uint8 {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var (
		info       *unix.TCPInfo
		controlErr error
	)
	err = raw.Control(func(fd uintptr) {
		info, controlErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if err == nil {
		err = controlErr
	}
	if err != nil {
		t.Fatal(err)
	}
	return info.State
}

// awaitKernelTCPState polls the client socket until it reaches state.
func awaitKernelTCPState(t *testing.T, conn *net.TCPConn, state uint8, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		current := kernelTCPState(t, conn)
		if current == state {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("client TCP state %d, want %d within %v", current, state, within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// kernelSocketError reads (and clears) SO_ERROR of the client socket: a
// reset leaves EPIPE or ECONNRESET there, a FIN leaves nothing.
func kernelSocketError(t *testing.T, conn *net.TCPConn) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var (
		value      int
		controlErr error
	)
	err = raw.Control(func(fd uintptr) {
		value, controlErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
	})
	if err == nil {
		err = controlErr
	}
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// A socket in CLOSE_WAIT that the test does not close itself only reaches
// CLOSE through a reset. (A clean close cannot be told by the state: Linux
// hands a socket entering TIME_WAIT over to a timewait socket and moves the
// full one to CLOSE too, so the clean case is checked by the read and SO_ERROR.)
const (
	kernelTCPClose     = 7
	kernelTCPCloseWait = 8
)

func awaitKernelReset(t *testing.T, conn *net.TCPConn, within time.Duration) {
	t.Helper()
	awaitKernelTCPState(t, conn, kernelTCPClose, within)
	if errno := kernelSocketError(t, conn); errno != int(unix.EPIPE) && errno != int(unix.ECONNRESET) {
		t.Fatalf("client socket closed with SO_ERROR %d, want a reset", errno)
	}
}

func assertClosedAfter(t *testing.T, closedAt time.Time, start time.Time, timeout time.Duration) {
	t.Helper()
	elapsed := closedAt.Sub(start)
	if elapsed < timeout-20*time.Millisecond {
		t.Fatalf("closed %v after the last activity, before the limit %v", elapsed, timeout)
	}
	if elapsed > timeout+time.Second {
		t.Fatalf("closed %v after the last activity, limit %v", elapsed, timeout)
	}
}

// The application finished its direction (shutdown), the remote stays open
// and silent: after the limit the application reads a clean EOF.
func TestGoSpliceHalfCloseClientFinishedSilentPeer(t *testing.T) {
	const timeout = 300 * time.Millisecond
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	s := newIdleSplice(t, fixture)
	_, err := s.client.Write([]byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	err = s.client.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	data, err := io.ReadAll(s.peer)
	if err != nil || string(data) != "request" {
		t.Fatalf("remote read %q, %v", data, err)
	}
	closeErr, closedAt := s.waitClose(t, 5*time.Second)
	if closeErr != nil {
		t.Fatalf("closed with %v, want a clean finish", closeErr)
	}
	assertClosedAfter(t, closedAt, start, timeout)
	data, err = io.ReadAll(s.client)
	if err != nil || len(data) != 0 {
		t.Fatalf("client read %q, %v, want a clean EOF", data, err)
	}
	if errno := kernelSocketError(t, s.client); errno != 0 {
		t.Fatalf("client socket SO_ERROR %d after the close, want a clean FIN", errno)
	}
	s.checkCounterArrays(t)
	if s.upload.Load() != int64(len("request")) {
		t.Fatalf("upload counter %d", s.upload.Load())
	}
}

// The application closed its socket entirely (the stand case).
func TestGoSpliceHalfCloseClientClosedSilentPeer(t *testing.T) {
	const timeout = 300 * time.Millisecond
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	s := newIdleSplice(t, fixture)
	err := s.client.Close()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = io.ReadAll(s.peer)
	if err != nil {
		t.Fatal(err)
	}
	_, closedAt := s.waitClose(t, 5*time.Second)
	assertClosedAfter(t, closedAt, start, timeout)
	s.checkCounterArrays(t)
}

// The remote finished, the application stays open and silent: after the
// limit the application gets a reset; what was delivered before is read.
//
// The acknowledgements of the tail come right after the limit is armed; they
// must not push the close to two limits.
func TestGoSpliceHalfClosePeerFinishedSilentClient(t *testing.T) {
	const timeout = 2 * time.Second
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	s := newIdleSplice(t, fixture)
	payload := kernelPayload(1024, 211)
	_, err := s.peer.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	err = s.peer.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	data, err := io.ReadAll(s.client)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("client read %d bytes, %v", len(data), err)
	}
	if state := kernelTCPState(t, s.client); state != kernelTCPCloseWait {
		t.Fatalf("client TCP state %d before the limit, want CLOSE_WAIT", state)
	}
	closeErr, closedAt := s.waitClose(t, 5*time.Second)
	if !errors.Is(closeErr, net.ErrClosed) {
		t.Fatalf("closed with %v, want the idle error", closeErr)
	}
	assertClosedAfter(t, closedAt, start, timeout)
	// The early check runs a quarter limit after arming: the close comes at
	// most that much past the limit, not a whole limit later.
	if elapsed := closedAt.Sub(start); elapsed > timeout+timeout/4+500*time.Millisecond {
		t.Fatalf("closed %v after the remote finished, limit %v: the acknowledged tail counted as activity a limit later", elapsed, timeout)
	}
	awaitKernelReset(t, s.client, time.Second)
	s.checkCounterArrays(t)
}

// Bytes after the half-close keep the connection; it closes one limit after
// the last of them.
func TestGoSpliceHalfCloseDataKeepsAlive(t *testing.T) {
	const timeout = 300 * time.Millisecond
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	s := newIdleSplice(t, fixture)
	err := s.client.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	const chunks = 16
	var last time.Time
	for index := range chunks {
		time.Sleep(timeout / 4)
		_, err = s.peer.Write([]byte{byte(index)})
		if err != nil {
			t.Fatalf("write %d: %v", index, err)
		}
		last = time.Now()
	}
	_, closedAt := s.waitClose(t, 5*time.Second)
	assertClosedAfter(t, closedAt, last, timeout)
	data, err := io.ReadAll(s.client)
	if err != nil || len(data) != chunks {
		t.Fatalf("client read %d of %d bytes, %v", len(data), chunks, err)
	}
	if s.download.Load() != chunks {
		t.Fatalf("download counter %d", s.download.Load())
	}
	s.checkCounterArrays(t)
}

// The remote sent a lot and finished; the application reads it slower than
// twice the limit. Delivery counts as activity: every byte arrives, no reset.
func TestGoSpliceHalfCloseSlowReader(t *testing.T) {
	const timeout = 300 * time.Millisecond
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500, socketBuffer: 16 << 10})
	s := newIdleSplice(t, fixture)
	payload := kernelPayload(4<<20, 223)
	written := make(chan error, 1)
	go func() {
		_, err := s.peer.Write(payload)
		if err == nil {
			err = s.peer.CloseWrite()
		}
		written <- err
	}()
	received := make([]byte, 0, len(payload))
	chunk := make([]byte, 4096)
	started := time.Now()
	for {
		n, err := s.client.Read(chunk)
		received = append(received, chunk[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("client read after %d bytes: %v", len(received), err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("client received %d of %d bytes", len(received), len(payload))
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 2*timeout {
		t.Fatalf("read took %v, the test needs longer than %v", elapsed, 2*timeout)
	}
	s.waitClose(t, 5*time.Second)
	s.checkCounterArrays(t)
}

// Both directions finished but the FIN to the application is stuck behind
// data it does not read: the limit still applies.
func TestGoSpliceHalfCloseBothFinishedStuck(t *testing.T) {
	const timeout = 300 * time.Millisecond
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500, socketBuffer: 16 << 10})
	s := newIdleSplice(t, fixture)
	err := s.client.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.peer.Write(kernelPayload(256<<10, 227))
	if err != nil {
		t.Fatal(err)
	}
	err = s.peer.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	closeErr, _ := s.waitClose(t, 5*time.Second)
	if !errors.Is(closeErr, net.ErrClosed) {
		t.Fatalf("closed with %v, want the idle error", closeErr)
	}
	s.checkCounterArrays(t)
}

// Both sides finish on their own: nothing changes, the limit never fires.
func TestGoSpliceHalfCloseNormalClose(t *testing.T) {
	const timeout = 2 * time.Second
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	s := newIdleSplice(t, fixture)
	start := time.Now()
	err := kernelTransfer(s.client, s.peer, kernelPayload(64<<10, 229), false)
	if err != nil {
		t.Fatal("upload:", err)
	}
	err = kernelTransfer(s.peer, s.client, kernelPayload(64<<10, 233), false)
	if err != nil {
		t.Fatal("download:", err)
	}
	closeErr, closedAt := s.waitClose(t, time.Second)
	if closeErr != nil {
		t.Fatalf("closed with %v, want a clean finish", closeErr)
	}
	if closedAt.Sub(start) > timeout/2 {
		t.Fatalf("normal close took %v", closedAt.Sub(start))
	}
	time.Sleep(timeout + 300*time.Millisecond)
	if count := s.closeCount.Load(); count != 1 {
		t.Fatalf("OnClose called %d times", count)
	}
	s.checkCounterArrays(t)
}

// The second direction finishes right around the limit: OnClose runs once.
func TestGoSpliceHalfCloseRace(t *testing.T) {
	const timeout = 100 * time.Millisecond
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	for round := range 30 {
		s := newIdleSplice(t, fixture)
		err := s.client.CloseWrite()
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(timeout - 10*time.Millisecond + time.Duration(round%5)*5*time.Millisecond)
		s.peer.CloseWrite()
		s.waitClose(t, 5*time.Second)
		time.Sleep(2 * timeout)
		if count := s.closeCount.Load(); count != 1 {
			t.Fatalf("round %d: OnClose called %d times", round, count)
		}
		s.checkCounterArrays(t)
	}
}

// Parity with the first part of SPEC 186, where sing-box copies the
// connection itself (route, no splice) and the go stack is the inbound:
// the remote finished, route made CloseWrite on the GoConn
// (finishConnectionCopy → N.CloseWrite), the application stayed silent, and
// after the limit route closes the GoConn (expire → common.Close). The limit
// is two minutes, more than the 60s orphaned FIN_WAIT_2 timeout of the
// stack, so the Close arrives with FIN_WAIT_2 older than that and the stack
// resets the application at once (handleCloseRequest → armKeepalive →
// expireKeepalive → sendReset). This test waits the full 60s to show it.
func TestGoHalfCloseRouteParity(t *testing.T) {
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	client, conn := fixture.pair(t, false)
	client.SetDeadline(time.Now().Add(2 * time.Minute))
	_, err := conn.Write([]byte("response"))
	if err != nil {
		t.Fatal(err)
	}
	err = conn.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(client)
	if err != nil || string(data) != "response" {
		t.Fatalf("client read %q, %v", data, err)
	}
	time.Sleep(goFinWait2Timeout + time.Second)
	if state := kernelTCPState(t, client); state != kernelTCPCloseWait {
		t.Fatalf("client TCP state %d before Close, want CLOSE_WAIT", state)
	}
	err = conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	awaitKernelReset(t, client, time.Second)
}

// The application finished, the remote keeps sending, and the application
// stops acknowledging: the transmit buffer of the stack is full of data in
// flight, the read from the socket is stalled and more of the answer waits in
// the socket. The limit must reset the application, not hand it a clean EOF
// on a cut answer. The application's acknowledgements are dropped with
// iptables (the test runs as root); the retransmit limit of the stack would
// reset only after about 76 s.
func TestGoSpliceHalfCloseStalledReadResets(t *testing.T) {
	const timeout = time.Second
	setSpliceIdleTimeout(t, timeout)
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 1500})
	s := newIdleSplice(t, fixture, func(conn *GoConn) {
		err := conn.SetWriteBuffer(64 << 10)
		if err != nil {
			t.Fatal(err)
		}
	})
	s.client.SetDeadline(time.Now().Add(time.Minute))
	s.peer.SetDeadline(time.Now().Add(time.Minute))
	err := s.client.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	// One continuous answer: the first 8 MiB grow the congestion window past
	// the 64 KiB buffer, then the acknowledgements stop and the whole buffer is
	// left in flight.
	go s.peer.Write(kernelPayload(64<<20, 239))
	_, err = io.ReadFull(s.client, make([]byte, 8<<20))
	if err != nil {
		t.Fatal("warm-up:", err)
	}
	rule := []string{"OUTPUT", "-o", fixture.options.Name, "-p", "tcp", "--sport", strconv.Itoa(s.client.LocalAddr().(*net.TCPAddr).Port), "-j", "DROP"}
	output, err := exec.Command("iptables", append([]string{"-w", "-I"}, rule...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("iptables: %v: %s", err, output)
	}
	t.Cleanup(func() { exec.Command("iptables", append([]string{"-w", "-D"}, rule...)...).Run() })
	type readResult struct {
		n   int64
		err error
	}
	read := make(chan readResult, 1)
	go func() {
		n, err := io.Copy(io.Discard, s.client)
		read <- readResult{n, err}
	}()
	closeErr, _ := s.waitClose(t, 10*time.Second)
	if !errors.Is(closeErr, net.ErrClosed) {
		t.Fatalf("closed with %v, want the idle error", closeErr)
	}
	select {
	case result := <-read:
		if result.err == nil {
			t.Fatalf("the application read a clean EOF after %d of the remaining bytes while the remote never finished", result.n)
		}
		t.Logf("the application got %d more bytes, then %v", result.n, result.err)
	case <-time.After(5 * time.Second):
		t.Fatal("the application saw neither EOF nor a reset")
	}
	s.checkCounterArrays(t)
}
