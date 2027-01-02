//go:build linux

package tun

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/ranges"

	F "github.com/sagernet/sing/common/format"
)

// The stand-ins behave as systemd does: resolvectl "asks for a password"
// (PROMPT) when the action is not allowed and the caller did not rule the
// question out. ALLOW lists the allowed actions, NEW is systemd 257 and later.
const fakeResolvectl = `#!/bin/sh
quiet=
if [ "$1" = --no-ask-password ]; then
	[ -n "$NEW" ] || { echo "resolvectl: unrecognized option '--no-ask-password'" >&2; exit 1; }
	quiet=1; shift
fi
[ "$1" = --version ] && exit 0
if [ "$1" = dnsovertls ] && [ $# = 1 ]; then
	echo "Global: $DOT"; echo "Link 2 (eth0): $DOT"; exit 0
fi
case " $ALLOW " in *" $1 "*) echo "DONE $*" >> "$JOURNAL"; exit 0;; esac
[ -n "$quiet" ] || echo "PROMPT $*" >> "$JOURNAL"
echo "Failed to set DNS configuration: Access denied" >&2; exit 1
`

const fakeBusctl = `#!/bin/sh
case "$*" in
*CheckAuthorization*) ;;
*) exit 1;;
esac
for action in $ALLOW; do
	case "$action" in
	dnsovertls) id=set-dns-over-tls;; domain) id=set-domains;; dns) id=set-dns-servers;;
	default-route) id=set-default-route;; *) id=$action;;
	esac
	case "$*" in *" org.freedesktop.resolve1.$id 0 0 "*) echo "(bba{ss}) true false 0"; exit 0;; esac
done
echo "(bba{ss}) false true 0"
`

type resolvedTestLogger struct {
	logger.ContextLogger
	lines chan string
}

func (l *resolvedTestLogger) Info(args ...any) { l.lines <- "INFO " + F.ToString(args...) }
func (l *resolvedTestLogger) Warn(args ...any) { l.lines <- "WARN " + F.ToString(args...) }

type resolvedTest struct {
	t       *testing.T
	tun     *NativeTun
	journal string
	lines   chan string
}

func newResolvedTest(t *testing.T, uid int, env map[string]string, modify func(*Options)) *resolvedTest {
	binDir := t.TempDir()
	for name, content := range map[string]string{"resolvectl": fakeResolvectl, "busctl": fakeBusctl} {
		err := os.WriteFile(filepath.Join(binDir, name), []byte(content), 0o755)
		if err != nil {
			t.Fatal(err)
		}
	}
	journal := filepath.Join(t.TempDir(), "journal")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("JOURNAL", journal)
	for _, name := range []string{"ALLOW", "NEW", "DOT", "DISABLE_NFTABLES"} {
		t.Setenv(name, env[name])
	}
	oldGetuid := resolvedGetuid
	resolvedGetuid = func() int { return uid }
	t.Cleanup(func() { resolvedGetuid = oldGetuid })
	lines := make(chan string, 16)
	options := Options{
		Name:                 "tun0",
		Inet4Address:         []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address:         []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		AutoRoute:            true,
		AutoRedirectMarkMode: true,
		Logger:               &resolvedTestLogger{logger.NOP(), lines},
	}
	if modify != nil {
		modify(&options)
	}
	return &resolvedTest{t, &NativeTun{options: options}, journal, lines}
}

func (r *resolvedTest) read(prefix string) []string {
	content, _ := os.ReadFile(r.journal)
	var lines []string
	for line := range strings.Lines(string(content)) {
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, strings.TrimSpace(strings.TrimPrefix(line, prefix)))
		}
	}
	return lines
}

func (r *resolvedTest) wait(prefix string, count int) []string {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		lines := r.read(prefix)
		if len(lines) >= count {
			return lines
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("want %d lines %q, have %q", count, prefix, r.read(""))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *resolvedTest) log() string {
	r.t.Helper()
	select {
	case line := <-r.lines:
		return line
	case <-time.After(20 * time.Second):
		r.t.Fatalf("no log line, calls: %q", r.read(""))
		return ""
	}
}

func (r *resolvedTest) start() {
	r.t.Helper()
	err := r.tun.setSearchDomainForSystemdResolved()
	if err != nil {
		r.t.Fatal(err)
	}
}

func TestResolvedNoPassword(t *testing.T) {
	for _, newSystemd := range []string{"", "1"} {
		t.Run("new="+newSystemd, func(t *testing.T) {
			r := newResolvedTest(t, 1000, map[string]string{"NEW": newSystemd, "DOT": "no", "ALLOW": "flush-caches"}, nil)
			r.start()
			line := r.log()
			if !strings.HasPrefix(line, "INFO ") || !strings.Contains(line, "set-dns-over-tls, set-domains, set-default-route, set-dns-servers") {
				t.Fatal(line)
			}
			r.tun.FlushDNSCache()
			r.wait("DONE flush-caches", 1)
			r.tun.unsetSearchDomainForSystemdResolved()
			r.wait("DONE flush-caches", 2)
			if prompts := r.read("PROMPT"); len(prompts) > 0 {
				t.Fatal("asked for a password: ", prompts)
			}
			if len(r.lines) > 0 {
				t.Fatal("more than one line: ", <-r.lines)
			}
		})
	}
}

func TestResolvedPolkitRuleStillWorks(t *testing.T) {
	for _, newSystemd := range []string{"", "1"} {
		t.Run("new="+newSystemd, func(t *testing.T) {
			r := newResolvedTest(t, 1000, map[string]string{"NEW": newSystemd, "ALLOW": "dnsovertls domain default-route dns revert flush-caches"}, nil)
			r.start()
			calls := strings.Join(r.wait("DONE", 4), "; ")
			if calls != "dnsovertls tun0 no; domain tun0 ~.; default-route tun0 true; dns tun0 172.19.0.2 fdfe:dcba:9876::2" {
				t.Fatal(calls)
			}
			r.tun.unsetSearchDomainForSystemdResolved()
			r.wait("DONE revert tun0", 1)
			if len(r.lines) > 0 {
				t.Fatal(<-r.lines)
			}
		})
	}
}

// A rule without set-dns-over-tls, as an early recipe had it.
func TestResolvedPartialPolkitRule(t *testing.T) {
	r := newResolvedTest(t, 1000, map[string]string{"DOT": "no", "ALLOW": "domain default-route dns revert"}, nil)
	r.start()
	r.wait("DONE", 3)
	line := r.log()
	if !strings.Contains(line, "(set-dns-over-tls)") {
		t.Fatal(line)
	}
}

func TestResolvedStrictDNSOverTLS(t *testing.T) {
	r := newResolvedTest(t, 1000, map[string]string{"DOT": "yes", "ALLOW": "domain default-route dns revert"}, nil)
	r.start()
	r.log()
	line := r.log()
	if !strings.HasPrefix(line, "WARN ") || !strings.Contains(line, "DNS over TLS is on (yes)") {
		t.Fatal(line)
	}
	if calls := r.read(""); len(calls) > 0 {
		t.Fatal(calls)
	}
}

// In the opportunistic mode the server decides: with TLS on port 853
// systemd-resolved stays there, without it goes back to port 53.
func TestResolvedOpportunisticDNSOverTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	_, tlsPort, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(closed.Addr().String())
	closed.Close()
	oldRuntimeDir, oldPort := resolvedRuntimeDir, resolvedTLSPort
	resolvedRuntimeDir = t.TempDir()
	t.Cleanup(func() { resolvedRuntimeDir, resolvedTLSPort = oldRuntimeDir, oldPort })
	err = os.WriteFile(filepath.Join(resolvedRuntimeDir, "resolv.conf"), []byte("# comment\nnameserver 127.0.0.1\nsearch .\n"), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	for _, testCase := range []struct {
		name, port, allow string
		warn              bool
	}{
		{"server with TLS", tlsPort, "", true},
		{"server without TLS", closedPort, "", false},
		// The queries go to the tunnel, which has no TLS.
		{"servers allowed", tlsPort, "domain default-route dns revert", false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			resolvedTLSPort = testCase.port
			r := newResolvedTest(t, 1000, map[string]string{"DOT": "opportunistic", "ALLOW": testCase.allow}, nil)
			control := r.tun.options.resolvedQuiet(filepath.Join(strings.Split(os.Getenv("PATH"), ":")[0], "resolvectl"))
			control.configure("tun0", r.tun.options.Logger, resolvedCommands("tun0", []string{"172.19.0.2"}))
			r.log()
			if testCase.warn {
				line := r.log()
				if !strings.HasPrefix(line, "WARN ") || !strings.Contains(line, "DNS over TLS is on (opportunistic)") {
					t.Fatal(line)
				}
			}
			if len(r.lines) > 0 {
				t.Fatal(<-r.lines)
			}
		})
	}
}

// Where nothing else brings the queries into the tunnel resolvectl is called
// as before, password or not.
func TestResolvedUnchanged(t *testing.T) {
	ownUID := uint32(os.Getuid())
	oldRuntimeDir := resolvedRuntimeDir
	resolvedRuntimeDir = t.TempDir()
	t.Cleanup(func() { resolvedRuntimeDir = oldRuntimeDir })
	for _, testCase := range []struct {
		name   string
		uid    int
		env    map[string]string
		modify func(*Options)
	}{
		{"root", 0, nil, nil},
		{"no auto_redirect", 1000, nil, func(o *Options) { o.AutoRedirectMarkMode = false }},
		{"dns_mode native", 1000, nil, func(o *Options) { o.DNSMode = DNSModeNative }},
		{"no IPv6 address", 1000, nil, func(o *Options) { o.Inet6Address = nil }},
		{"include_interface", 1000, nil, func(o *Options) { o.IncludeInterface = []string{"br-lan"} }},
		{"systemd-resolved excluded", 1000, nil, func(o *Options) { o.ExcludeUID = []ranges.Range[uint32]{ranges.NewSingle(ownUID)} }},
		{"systemd-resolved not included", 1000, nil, func(o *Options) { o.IncludeUID = []ranges.Range[uint32]{ranges.NewSingle(ownUID + 1)} }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			r := newResolvedTest(t, testCase.uid, testCase.env, testCase.modify)
			r.start()
			r.wait("PROMPT", 4)
			r.tun.unsetSearchDomainForSystemdResolved()
			r.wait("PROMPT revert", 1)
		})
	}
	r := newResolvedTest(t, 1000, nil, func(o *Options) { o.ExcludeUID = []ranges.Range[uint32]{ranges.NewSingle(ownUID + 1)} })
	if !r.tun.options.resolvedIntercepted() {
		t.Fatal("another excluded user must not matter")
	}
	r = newResolvedTest(t, 1000, map[string]string{"DISABLE_NFTABLES": "1"}, nil)
	if !r.tun.options.resolvedIntercepted() {
		t.Fatal("the iptables mode has DNS rules as well")
	}
}

func TestProcessStartTime(t *testing.T) {
	startTime, err := strconv.ParseUint(processStartTime(), 10, 64)
	if err != nil || startTime == 0 {
		t.Fatal(startTime, err)
	}
}
