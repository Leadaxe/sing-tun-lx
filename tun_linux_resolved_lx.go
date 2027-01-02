//go:build linux

package tun

// lx: SPEC 229. The core of a desktop user is not root: it carries
// CAP_NET_ADMIN, which systemd-resolved does not look at. Every resolvectl
// call then goes to Polkit, and the system asks for a password at each start,
// stop and network change. With auto_redirect the answer does not matter for
// DNS: port 53 is redirected into the tunnel by nftables whichever server
// systemd-resolved asks. So the calls stay, for the users whose Polkit rules
// allow them, but they never ask.

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/ranges"
)

const (
	resolvedCommandTimeout = 10 * time.Second
	resolvedProbeTimeout   = 5 * time.Second
)

// Variables for the tests.
var (
	resolvedGetuid     = os.Geteuid
	resolvedRuntimeDir = "/run/systemd/resolve"
	resolvedTLSPort    = "853"
)

// resolvectlQuietFlag remembers by path whether resolvectl has --no-ask-password.
var resolvectlQuietFlag sync.Map

// resolvedActions maps the resolvectl commands in use to their Polkit actions.
var resolvedActions = map[string]string{
	"dnsovertls":    "set-dns-over-tls",
	"domain":        "set-domains",
	"default-route": "set-default-route",
	"dns":           "set-dns-servers",
	"revert":        "revert",
	"flush-caches":  "flush-caches",
}

// resolvedIntercepted reports whether the queries systemd-resolved sends to
// port 53 reach the tunnel without its cooperation. It must stay false
// wherever they do not: there a refused resolvectl is a DNS leak.
func (o *Options) resolvedIntercepted() bool {
	if !o.AutoRedirectMarkMode || o.DNSModeOrDefault() != DNSModeHijack || o.NetNs != "" {
		return false
	}
	// The iptables mode has no DNS rules.
	disableNFTables, err := strconv.ParseBool(os.Getenv("DISABLE_NFTABLES"))
	if err == nil && disableNFTables {
		return false
	}
	// Same condition as shouldSkipOutputChain.
	if len(o.IncludeInterface) > 0 && !common.Contains(o.IncludeInterface, "lo") || common.Contains(o.ExcludeInterface, "lo") {
		return false
	}
	// The queries of a family without an address here leave past the tunnel.
	inet4DNS, err := o.Inet4DNSAddress()
	if err != nil || len(inet4DNS) == 0 {
		return false
	}
	inet6DNS, err := o.Inet6DNSAddress()
	if err != nil || len(inet6DNS) == 0 {
		return false
	}
	excludedUID := o.ExcludedRanges()
	if len(excludedUID) == 0 {
		return true
	}
	info, err := os.Stat(resolvedRuntimeDir)
	if err != nil {
		return false
	}
	stat, loaded := info.Sys().(*syscall.Stat_t)
	return loaded && !common.Any(excludedUID, func(it ranges.Range[uint32]) bool {
		return it.Start <= stat.Uid && stat.Uid <= it.End
	})
}

// resolvedQuiet is nil when resolvectl is to be called the upstream way.
func (o *Options) resolvedQuiet(ctlPath string) *resolvedQuietControl {
	if resolvedGetuid() == 0 || !o.resolvedIntercepted() {
		return nil
	}
	return &resolvedQuietControl{ctlPath: ctlPath}
}

// resolvedQuietControl calls resolvectl so that it never asks for a password.
type resolvedQuietControl struct {
	ctlPath string
}

func (c *resolvedQuietControl) output(path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), resolvedCommandTimeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	return string(output), err
}

// run reports whether the system refused the command.
func (c *resolvedQuietControl) run(command string, args ...string) (refused bool) {
	args = append([]string{command}, args...)
	if c.hasQuietFlag() {
		args = append([]string{"--no-ask-password"}, args...)
	} else if !c.authorized("org.freedesktop.resolve1." + resolvedActions[command]) {
		// Up to systemd 255 it is systemd-resolved that tells Polkit to ask,
		// whatever the caller wants, so the question is put to Polkit first.
		return true
	}
	output, err := c.output(c.ctlPath, args...)
	if err == nil {
		return false
	}
	output = strings.ToLower(output)
	return strings.Contains(output, "authentication required") || strings.Contains(output, "access denied") || strings.Contains(output, "not authorized")
}

// hasQuietFlag: resolvectl has --no-ask-password since systemd 257.
func (c *resolvedQuietControl) hasQuietFlag() bool {
	known, loaded := resolvectlQuietFlag.Load(c.ctlPath)
	if loaded {
		return known.(bool)
	}
	_, err := c.output(c.ctlPath, "--no-ask-password", "--version")
	resolvectlQuietFlag.Store(c.ctlPath, err == nil)
	return err == nil
}

// authorized asks Polkit about this process without user interaction. Only an
// explicit "no" counts: an action this version of systemd does not have is not
// guarded, and without Polkit nobody asks for a password.
func (c *resolvedQuietControl) authorized(action string) bool {
	busctlPath, err := exec.LookPath("busctl")
	if err != nil {
		return false
	}
	output, err := c.output(busctlPath, "--system", "call",
		"org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority",
		"CheckAuthorization", "(sa{sv})sa{ss}us",
		"unix-process", "3", "pid", "u", strconv.Itoa(os.Getpid()), "start-time", "t", processStartTime(), "uid", "i", strconv.Itoa(os.Getuid()),
		action, "0", "0", "")
	if err != nil {
		return true
	}
	fields := strings.Fields(output) // (bba{ss}) false true 0
	return len(fields) < 2 || fields[1] == "true"
}

// processStartTime is field 22 of /proc/self/stat; 0 lets Polkit look it up.
func processStartTime() string {
	content, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return "0"
	}
	// The second field is the name in parentheses and may contain spaces.
	fields := bytes.Fields(content[bytes.LastIndexByte(content, ')')+1:])
	if len(fields) < 20 {
		return "0"
	}
	return string(fields[19])
}

// dnsOverTLS returns the mode in effect for the servers systemd-resolved
// already has: "yes", "opportunistic" or "".
func (c *resolvedQuietControl) dnsOverTLS() string {
	output, _ := c.output(c.ctlPath, "dnsovertls")
	lines := common.Map(strings.Split(output, "\n"), strings.TrimSpace)
	for _, mode := range []string{"yes", "opportunistic"} {
		if common.Any(lines, func(it string) bool { return strings.HasSuffix(it, ": "+mode) }) {
			return mode
		}
	}
	return ""
}

// serverSpeaksTLS reports whether one of the servers of systemd-resolved takes
// TLS on port 853. In the opportunistic mode it then stays there, with a
// certificate of any kind; without an answer it goes back to port 53.
func serverSpeaksTLS() bool {
	content, err := os.ReadFile(resolvedRuntimeDir + "/resolv.conf")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: resolvedProbeTimeout}, "tcp", net.JoinHostPort(fields[1], resolvedTLSPort), &tls.Config{InsecureSkipVerify: true})
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

func (c *resolvedQuietControl) configure(name string, log logger.Logger, commands [][]string) {
	var (
		refused    []string
		ownServers bool
		mode       string
	)
	for _, command := range commands {
		if !c.run(command[0], command[1:]...) {
			continue
		}
		refused = append(refused, resolvedActions[command[0]])
		switch command[0] {
		case "dnsovertls":
			mode = c.dnsOverTLS()
		case "dns":
			ownServers = true
			if mode == "" {
				mode = c.dnsOverTLS()
			}
		}
		if mode == "yes" {
			// The interface would take the strict mode over, and the tunnel
			// does not answer on port 853: leave systemd-resolved as it is.
			break
		}
	}
	if len(refused) == 0 || log == nil {
		return
	}
	log.Info("systemd-resolved: no permission to configure ", name, " (", strings.Join(refused, ", "), "), DNS is intercepted by auto_redirect")
	// Port 853 is not redirected.
	if mode == "yes" || mode == "opportunistic" && ownServers && serverSpeaksTLS() {
		log.Warn("systemd-resolved: DNS over TLS is on (", mode, "), DNS rules do not see its queries; set DNSOverTLS=no in resolved.conf or allow org.freedesktop.resolve1 actions in Polkit")
	}
}

func (c *resolvedQuietControl) flushCaches() {
	c.run("flush-caches")
}

// close also drops what systemd-resolved cached while the tunnel was up: with
// its own interface the cache would have gone together with the interface.
func (c *resolvedQuietControl) close(name string) {
	if c.run("revert", name) {
		c.flushCaches()
	}
}

// flushResolvedCache drops the answers systemd-resolved got before the
// redirect was there.
func (r *autoRedirect) flushResolvedCache() {
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return
	}
	quiet := r.tunOptions.resolvedQuiet(ctlPath)
	if quiet != nil {
		go quiet.flushCaches()
	}
}

func resolvedCommands(name string, dnsAddress []string) [][]string {
	return [][]string{
		{"dnsovertls", name, "no"},
		{"domain", name, "~."},
		{"default-route", name, "true"},
		append([]string{"dns", name}, dnsAddress...),
	}
}
