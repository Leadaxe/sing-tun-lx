//go:build !windows

package tun

// lx/040: исчерпание дескрипторов (инцидент lex 2026-12-01). EMFILE на Accept
// не означает смерти listener'а: петля обязана ждать на том же listener'е, а
// не пересоздавать его; неудачный relisten обязан повторяться, а не убивать
// петлю навсегда.

import (
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// faultyListener отдаёт заданные ошибки перед тем, как пустить Accept к
// настоящему listener'у. Close не закрывает настоящий listener — его fd
// остаётся занят, как при настоящем исчерпании.
type faultyListener struct {
	net.Listener
	errs     chan error
	accepted atomic.Int32
}

func (l *faultyListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.errs:
		return nil, &net.OpError{Op: "accept", Net: "tcp4", Err: os.NewSyscallError("accept4", err)}
	default:
	}
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func (l *faultyListener) Close() error {
	return nil
}

func newFaultySystem(t *testing.T, errs ...error) (*System, *faultyListener) {
	t.Helper()
	s := &System{
		ctx:          t.Context(),
		logger:       nopLogger(),
		inet4Address: selfHealTestAddress,
		udpTimeout:   time.Minute,
	}
	s.tcpNat4 = NewNat(s.ctx)
	ln, err := s.listenTCP(false)
	if err != nil {
		t.Fatalf("listenTCP: %v", err)
	}
	t.Cleanup(func() {
		s.closing.Store(true)
		_ = ln.Close()
		s.listenAccess.Lock()
		if s.tcpListener != nil {
			_ = s.tcpListener.Close()
		}
		s.listenAccess.Unlock()
	})
	faulty := &faultyListener{Listener: ln, errs: make(chan error, len(errs))}
	for _, e := range errs {
		faulty.errs <- e
	}
	s.tcpListener = faulty
	s.tcpPort.Store(uint32(ln.Addr().(*net.TCPAddr).Port))
	return s, faulty
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestSystemAcceptLoopTransientErrorKeepsListener(t *testing.T) {
	// 6 отказов подряд: паузы 5+10+20+40+80+160 = 315 мс.
	s, faulty := newFaultySystem(t,
		syscall.EMFILE, syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.EMFILE, syscall.EMFILE)
	oldPort := currentTCPPort(s)
	started := time.Now()
	spawnAcceptLoop(s, faulty)

	if err := dialForwarder(t, oldPort); err != nil {
		t.Fatalf("connect during fd exhaustion: %v", err)
	}
	waitFor(t, 5*time.Second, "accept after the transient errors", func() bool {
		return faulty.accepted.Load() > 0
	})
	if elapsed := time.Since(started); elapsed < 300*time.Millisecond {
		t.Fatalf("6 transient failures took %v — accept loop is spinning without a pause", elapsed)
	}
	if got := s.acceptRecoveries.Load(); got != 0 {
		t.Fatalf("transient errors recreated the listener %d times, want 0", got)
	}
	if port := currentTCPPort(s); port != oldPort {
		t.Fatalf("transient errors changed port %d → %d", oldPort, port)
	}
}

// Сценарий lex: соединение лежит в очереди ядра, а accept4 возвращает
// настоящий EMFILE. Listener и порт обязаны пережить это без пересоздания.
func TestSystemAcceptLoopSurvivesRealDescriptorExhaustion(t *testing.T) {
	s, faulty := newFaultySystem(t)
	port := currentTCPPort(s)
	client, err := net.DialTimeout("tcp4", faulty.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	release := exhaustDescriptors(t)
	spawnAcceptLoop(s, faulty)

	time.Sleep(400 * time.Millisecond)
	accepted, recoveries := faulty.accepted.Load(), s.acceptRecoveries.Load()
	release()
	if accepted != 0 {
		t.Skipf("accept succeeded with descriptors exhausted — the limit did not bite")
	}
	if recoveries != 0 {
		t.Fatalf("EMFILE recreated the listener %d times, want 0", recoveries)
	}

	// Linux оставляет соединение в очереди, и оно принимается после
	// освобождения fd. Darwin сбрасывает его при EMFILE, поэтому живость
	// listener'а проверяется новым соединением на тот же порт.
	if err := dialForwarder(t, port); err != nil {
		t.Fatalf("connect after descriptors were freed: %v", err)
	}
	waitFor(t, 5*time.Second, "accept after descriptors were freed", func() bool {
		return faulty.accepted.Load() > 0
	})
	if got := s.acceptRecoveries.Load(); got != 0 {
		t.Fatalf("listener recreated %d times, want 0", got)
	}
	if now := currentTCPPort(s); now != port {
		t.Fatalf("port changed %d → %d", port, now)
	}
}

// Listener умер, а дескрипторов на новый нет: петля обязана дождаться их
// освобождения и поднять listener, а не выйти навсегда.
func TestSystemAcceptLoopRelistenRetriesUntilDescriptorsFree(t *testing.T) {
	s, faulty := newFaultySystem(t, syscall.EINVAL)
	oldPort := currentTCPPort(s)

	release := exhaustDescriptors(t)
	spawnAcceptLoop(s, faulty)

	time.Sleep(400 * time.Millisecond)
	if got := s.acceptRecoveries.Load(); got != 0 {
		release()
		t.Fatalf("listener recreated with no free descriptors (recoveries: %d)", got)
	}
	release()

	waitFor(t, 5*time.Second, "relisten after descriptors were freed", func() bool {
		return s.acceptRecoveries.Load() == 1
	})
	newPort := currentTCPPort(s)
	if newPort == oldPort {
		t.Fatalf("recovered port equals dead port %d", oldPort)
	}
	if err := dialForwarder(t, newPort); err != nil {
		t.Fatalf("connect to recreated listener (port %d) failed: %v", newPort, err)
	}
}

// exhaustDescriptors занимает все свободные fd процесса и возвращает функцию,
// которая их освобождает и возвращает прежний лимит.
func exhaustDescriptors(t *testing.T) (release func()) {
	t.Helper()
	var saved unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &saved); err != nil {
		t.Skipf("getrlimit: %v", err)
	}
	lowered := saved
	lowered.Cur = 256
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lowered); err != nil {
		t.Skipf("setrlimit: %v", err)
	}
	var hogs []*os.File
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			break
		}
		hogs = append(hogs, f)
	}
	var released bool
	release = func() {
		if released {
			return
		}
		released = true
		for _, f := range hogs {
			_ = f.Close()
		}
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &saved)
	}
	t.Cleanup(release)
	if len(hogs) == 0 {
		t.Skip("no descriptors left to take — the process already holds more than the lowered limit")
	}
	return release
}
