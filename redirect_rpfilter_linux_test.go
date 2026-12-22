package tun

// lx: the log trace of the rp_filter save and restore around auto-redirect.
// A temporary directory stands in for /proc/sys/net/ipv4/conf, so the tests
// pin what is written back and the exact lines, not the kernel.

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	F "github.com/sagernet/sing/common/format"
)

type rpFilterLogRecorder struct {
	lines []string
}

func (l *rpFilterLogRecorder) add(level string, args []any) {
	l.lines = append(l.lines, level+" "+F.ToString(args...))
}
func (l *rpFilterLogRecorder) Trace(args ...any) { l.add("trace", args) }
func (l *rpFilterLogRecorder) Debug(args ...any) { l.add("debug", args) }
func (l *rpFilterLogRecorder) Info(args ...any)  { l.add("info", args) }
func (l *rpFilterLogRecorder) Warn(args ...any)  { l.add("warn", args) }
func (l *rpFilterLogRecorder) Error(args ...any) { l.add("error", args) }
func (l *rpFilterLogRecorder) Fatal(args ...any) { l.add("fatal", args) }
func (l *rpFilterLogRecorder) Panic(args ...any) { l.add("panic", args) }

func (l *rpFilterLogRecorder) take() []string {
	lines := l.lines
	l.lines = nil
	return lines
}

// newRPFilterConf points the package at a fake conf directory holding the
// given entries and returns a setter and a getter for a key.
func newRPFilterConf(t *testing.T, values map[string]string) (set func(name, value string), get func(name string) string) {
	t.Helper()
	dir := t.TempDir()
	oldDir, oldWrite := rpFilterConfDir, rpFilterWriteFile
	rpFilterConfDir = dir + "/"
	t.Cleanup(func() {
		rpFilterConfDir, rpFilterWriteFile = oldDir, oldWrite
	})
	set = func(name, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "rp_filter"), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	get = func(name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(dir, name, "rp_filter"))
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	for name, value := range values {
		set(name, value)
	}
	return set, get
}

func newRPFilterRedirect(t *testing.T, log *rpFilterLogRecorder) *autoRedirect {
	// The registry is a package global keyed by the namespace name.
	return &autoRedirect{logger: log, tunOptions: &Options{NetNs: t.Name()}}
}

// zeroRPFilter is what enableForwarding does right after saveRPFilter.
func zeroRPFilter(set func(name, value string), names ...string) {
	for _, name := range names {
		set(name, "0")
	}
}

func expectRPFilterLines(t *testing.T, log *rpFilterLogRecorder, want ...string) {
	t.Helper()
	got := log.take()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("log lines:\n got %q\nwant %q", got, want)
	}
}

func TestRPFilterLogSaveAndRestore(t *testing.T) {
	set, get := newRPFilterConf(t, map[string]string{"all": "1", "default": "1", "lo": "0", "eth0": "2", "br-lan": "1"})
	log := &rpFilterLogRecorder{}
	redirect := newRPFilterRedirect(t, log)

	redirect.saveRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: setting rp_filter to 0 (was: all=1, default=1, br-lan=1, eth0=2)")
	zeroRPFilter(set, "all", "default", "eth0", "br-lan")

	redirect.restoreRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter restored (all=1, default=1, br-lan=1, eth0=2)")
	for name, want := range map[string]string{"all": "1", "default": "1", "lo": "0\n", "eth0": "2", "br-lan": "1"} {
		if got := get(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// Every key is 0 before the start: a machine without reverse path filtering,
// or the trace of an earlier run that was killed before its restore.
func TestRPFilterLogAlreadyZero(t *testing.T) {
	_, get := newRPFilterConf(t, map[string]string{"all": "0", "default": "0", "eth0": "0"})
	log := &rpFilterLogRecorder{}
	redirect := newRPFilterRedirect(t, log)

	redirect.saveRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter is already 0 everywhere, nothing to restore on stop")

	redirect.restoreRPFilter()
	expectRPFilterLines(t, log)
	if got := get("all"); got != "0\n" {
		t.Errorf("all: got %q, want it untouched", got)
	}
}

// In a running core the TUN is up before the redirect starts, and NativeTun has
// set its own rp_filter to 2: that must neither hide the line about the zeros
// left by a killed run nor get into the remembered values.
func TestRPFilterLogOwnTun(t *testing.T) {
	set, _ := newRPFilterConf(t, map[string]string{"all": "0", "default": "0", "eth0": "0", "tun0": "2"})
	log := &rpFilterLogRecorder{}
	redirect := newRPFilterRedirect(t, log)
	redirect.tunOptions.Name = "tun0"

	redirect.saveRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter is already 0 everywhere, nothing to restore on stop")
	zeroRPFilter(set, "tun0")
	redirect.restoreRPFilter()
	expectRPFilterLines(t, log)

	set("all", "1")
	set("tun0", "2")
	redirect.saveRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: setting rp_filter to 0 (was: all=1)")
	zeroRPFilter(set, "all", "tun0")
	redirect.restoreRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter restored (all=1)")
}

// The second auto-redirect of the process in the same namespace finds the
// zeros of the first one: that is not a killed run, so it says nothing, and
// the values come back when the last of the two closes.
func TestRPFilterLogSecondOwner(t *testing.T) {
	set, get := newRPFilterConf(t, map[string]string{"all": "1", "default": "1"})
	log := &rpFilterLogRecorder{}
	first, second := newRPFilterRedirect(t, log), newRPFilterRedirect(t, log)

	first.saveRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: setting rp_filter to 0 (was: all=1, default=1)")
	zeroRPFilter(set, "all", "default")

	second.saveRPFilter()
	expectRPFilterLines(t, log)

	first.restoreRPFilter()
	expectRPFilterLines(t, log)
	if got := get("all"); got != "0\n" {
		t.Errorf("all after the first close: got %q, want 0", got)
	}

	second.restoreRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter restored (all=1, default=1)")
}

// A key someone changed while the core ran is left alone and named; a link
// that is gone is skipped without a word.
func TestRPFilterLogChangedAndGone(t *testing.T) {
	set, get := newRPFilterConf(t, map[string]string{"all": "1", "default": "1", "eth0": "2", "wg0": "1"})
	log := &rpFilterLogRecorder{}
	redirect := newRPFilterRedirect(t, log)

	redirect.saveRPFilter()
	log.take()
	zeroRPFilter(set, "all", "default", "eth0", "wg0")
	set("eth0", "1")
	if err := os.RemoveAll(filepath.Join(rpFilterConfDir, "wg0")); err != nil {
		t.Fatal(err)
	}

	redirect.restoreRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter restored (all=1, default=1); left alone, changed while running: eth0=1")
	if got := get("eth0"); got != "1\n" {
		t.Errorf("eth0: got %q, want the foreign value", got)
	}
}

func TestRPFilterLogNothingRestored(t *testing.T) {
	set, _ := newRPFilterConf(t, map[string]string{"all": "1"})
	log := &rpFilterLogRecorder{}
	redirect := newRPFilterRedirect(t, log)

	redirect.saveRPFilter()
	log.take()
	set("all", "2")

	redirect.restoreRPFilter()
	expectRPFilterLines(t, log, "info auto_redirect: rp_filter not restored; left alone, changed while running: all=2")
}

// A refused write is a warning of its own; the info line names only what
// really came back.
func TestRPFilterLogRestoreFailure(t *testing.T) {
	set, get := newRPFilterConf(t, map[string]string{"all": "1", "eth0": "2"})
	log := &rpFilterLogRecorder{}
	redirect := newRPFilterRedirect(t, log)

	redirect.saveRPFilter()
	log.take()
	zeroRPFilter(set, "all", "eth0")
	refused := errors.New("read-only file system")
	rpFilterWriteFile = func(path string, content []byte, mode os.FileMode) error {
		if filepath.Base(filepath.Dir(path)) == "eth0" {
			return refused
		}
		return os.WriteFile(path, content, mode)
	}

	redirect.restoreRPFilter()
	expectRPFilterLines(
		t, log,
		"warn auto_redirect: restore rp_filter of eth0 to 2: read-only file system",
		"info auto_redirect: rp_filter restored (all=1)",
	)
	if got := get("eth0"); got != "0\n" {
		t.Errorf("eth0: got %q, want 0 left by the failed write", got)
	}
}
