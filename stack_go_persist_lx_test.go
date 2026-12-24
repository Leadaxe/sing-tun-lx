package tun

// lx: tests of the end of the zero-window probes (stack_go_persist_lx.go,
// sing-box-lx SPEC 205). Two go stacks over memory links: no kernel, no root.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// persistPair is a connection between two stacks whose receiver does not read
// until the test does, with more written than the window takes.
type persistPair struct {
	sender   *GoConn
	receiver net.Conn
	cut      atomic.Bool  // the peer has vanished
	sent     atomic.Int64 // packets of the sender: probes once the window is closed
	written  chan error
	size     int
}

func newPersistPair(t *testing.T) *persistPair {
	t.Helper()
	const mtu = 1400
	pair := &persistPair{written: make(chan error, 1), size: 32 << 20}
	var devices [2]*MemoryTun
	var stacks [2]*Go
	addresses := [2]netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	for i := range devices {
		devices[i] = NewMemoryTun(MemoryTunOptions{MTU: mtu, Outbound: func(packets []*buf.Buffer) {
			if i == 0 {
				pair.sent.Add(int64(len(packets)))
			}
			if pair.cut.Load() {
				buf.ReleaseMulti(packets)
				return
			}
			_ = devices[1-i].WriteBuffers(packets)
		}})
	}
	for i := range stacks {
		stack, err := NewGo(StackOptions{
			Context: t.Context(), Tun: devices[i], Logger: logger.NOP(),
			TunOptions: Options{MTU: mtu, Inet4Address: []netip.Prefix{netip.PrefixFrom(addresses[i], 24)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		err = stack.Start()
		if err != nil {
			t.Fatal(err)
		}
		stacks[i] = stack
		t.Cleanup(func() {
			stack.Close()
			devices[i].Close()
		})
	}
	server := netip.AddrPortFrom(addresses[1], 80)
	listener, err := stacks[1].ListenTCP(server)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pair.sender, err = stacks[0].DialTCP(ctx, addresses[0], server)
	if err != nil {
		t.Fatal(err)
	}
	pair.receiver, err = listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, writeErr := pair.sender.Write(make([]byte, pair.size))
		pair.written <- writeErr
	}()
	// The window is closed once everything sent is acknowledged and the
	// permit to send does not move.
	deadline := time.Now().Add(10 * time.Second)
	for closed := 0; closed < 20; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the window did not close")
		}
		unacked := pair.sender.sendUnacked.Load()
		if unacked > 1 && pair.sender.sendPermit.Load()&^goPermitWindowBit == unacked {
			closed++
		} else {
			closed = 0
		}
	}
	return pair
}

func setPersistProbeLimit(t *testing.T, limit uint8) {
	t.Helper()
	previous := goPersistProbeLimit
	goPersistProbeLimit = limit
	t.Cleanup(func() { goPersistProbeLimit = previous })
}

// A peer that vanished with a closed window: the probes end and the writer
// gets a timeout.
func TestGoPersistVanishedPeer(t *testing.T) {
	setPersistProbeLimit(t, 3)
	pair := newPersistPair(t)
	pair.cut.Store(true)
	select {
	case err := <-pair.written:
		if !errors.Is(err, syscall.ETIMEDOUT) {
			t.Fatalf("write to a vanished peer: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the probes do not end")
	}
}

// A peer that is alive and does not read is kept past the limit, and gets the
// rest when it reads again. Lost probes in between do not add up.
func TestGoPersistPausedReader(t *testing.T) {
	setPersistProbeLimit(t, 2)
	pair := newPersistPair(t)
	awaitProbe := func() {
		seen := pair.sent.Load()
		for deadline := time.Now().Add(30 * time.Second); pair.sent.Load() == seen; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("no probe")
			}
		}
		time.Sleep(50 * time.Millisecond) // the answer
	}
	for range 2 {
		pair.cut.Store(true)
		awaitProbe()
		pair.cut.Store(false)
		awaitProbe()
	}
	select {
	case err := <-pair.written:
		t.Fatalf("a paused reader was cut: %v", err)
	default:
	}
	pair.receiver.SetReadDeadline(time.Now().Add(30 * time.Second))
	_, err := io.CopyN(io.Discard, pair.receiver, int64(pair.size))
	if err != nil {
		t.Fatal(err)
	}
	if err = <-pair.written; err != nil {
		t.Fatal(err)
	}
}
