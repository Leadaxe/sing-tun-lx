//go:build linux

package tun

// lx: SPEC 233. With auto_redirect the routing rules send only marked packets
// into the tunnel, and it is the firewall that sets the mark. Upstream 1.14
// does this in nftables only: with DISABLE_NFTABLES nothing set it, and all
// traffic went past the tunnel without a word. These chains set it.

import (
	"os/exec"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/ranges"

	"golang.org/x/sys/unix"
)

func (r *autoRedirect) iptablesMarkChains() (output string, preRouting string) {
	return r.tableName + "-mark-output", r.tableName + "-mark-prerouting"
}

// iptablesMarkRules returns the rules of both chains without "-t mangle -A".
// Addresses are not matched here: an excluded one has no route in the table of
// the tunnel and goes on to the main one.
func (r *autoRedirect) iptablesMarkRules(isIPv6 bool) []string {
	output, preRouting := r.iptablesMarkChains()
	// The same as in nftables. The broadcast answers of a DHCP server of this
	// machine would otherwise go to the tunnel.
	excluded := []string{"169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"}
	if isIPv6 {
		excluded = []string{"fe80::/10", "ff00::/8"}
	}
	setMark := F.ToString(" -j MARK --set-mark ", r.tunOptions.AutoRedirectInputMark)
	var rules []string
	if !r.shouldSkipOutputChain() {
		rules = append(rules, F.ToString(output, " -m mark --mark ", r.tunOptions.AutoRedirectOutputMark, "/", r.outputMarkMask, " -j RETURN"))
		for _, uidRange := range r.tunOptions.ExcludedRanges() {
			rules = append(rules, output+" -m owner --uid-owner "+iptablesUIDRange(uidRange)+" -j RETURN")
		}
	}
	rules = append(rules, preRouting+" -i "+r.tunOptions.Name+" -j RETURN")
	for _, name := range r.tunOptions.ExcludeInterface {
		rules = append(rules, preRouting+" -i "+name+" -j RETURN")
	}
	for _, chain := range []string{output, preRouting} {
		if chain == output && r.shouldSkipOutputChain() {
			continue
		}
		// The answers of a connection that came from outside go back the same way.
		rules = append(rules, chain+" -m conntrack --ctdir REPLY -j RETURN")
		for _, address := range excluded {
			rules = append(rules, chain+" -d "+address+" -j RETURN")
		}
		if chain == preRouting && len(r.tunOptions.IncludeInterface) > 0 {
			for _, name := range r.tunOptions.IncludeInterface {
				rules = append(rules, chain+" -i "+name+setMark)
			}
			continue
		}
		rules = append(rules, chain+setMark)
	}
	return rules
}

func iptablesUIDRange(uidRange ranges.Range[uint32]) string {
	if uidRange.Start == uidRange.End {
		return F.ToString(uidRange.Start)
	}
	return F.ToString(uidRange.Start, "-", uidRange.End)
}

func (r *autoRedirect) setupIPTablesMark(iptablesPath string, isIPv6 bool) error {
	if !r.tunOptions.AutoRedirectMarkMode {
		return nil
	}
	output, preRouting := r.iptablesMarkChains()
	var commands []string
	for _, chain := range []string{output, preRouting} {
		commands = append(commands, "-N "+chain)
	}
	for _, rule := range r.iptablesMarkRules(isIPv6) {
		commands = append(commands, "-A "+rule)
	}
	commands = append(commands, "-I OUTPUT -j "+output, "-I PREROUTING -j "+preRouting)
	for i, command := range commands {
		commands[i] = "-t mangle " + command
	}
	// OpenWrt rejects what it forwards to an interface without a zone. Accept it
	// there only, as configureOpenWRTFirewall4 does: elsewhere the forwarding
	// policy is the business of the machine.
	_, err := exec.LookPath("fw3")
	if err == nil {
		forward := r.tableName + "-forward"
		commands = append(commands,
			"-t filter -N "+forward,
			"-t filter -A "+forward+" -o "+r.tunOptions.Name+" -j ACCEPT",
			"-t filter -A "+forward+" -i "+r.tunOptions.Name+" -j ACCEPT",
			"-t filter -I FORWARD -j "+forward,
		)
	}
	for _, command := range commands {
		err = r.runShell(iptablesPath, command)
		if err != nil {
			return E.Cause(err, "set the marks of auto_redirect")
		}
	}
	return nil
}

func (r *autoRedirect) cleanupIPTablesMark(iptablesPath string) {
	if !r.tunOptions.AutoRedirectMarkMode {
		return
	}
	output, preRouting := r.iptablesMarkChains()
	_ = r.runShell(iptablesPath, "-t mangle -D OUTPUT -j", output)
	_ = r.runShell(iptablesPath, "-t mangle -D PREROUTING -j", preRouting)
	for _, chain := range []string{output, preRouting} {
		_ = r.runShell(iptablesPath, "-t mangle -F", chain)
		_ = r.runShell(iptablesPath, "-t mangle -X", chain)
	}
	forward := r.tableName + "-forward"
	_ = r.runShell(iptablesPath, "-t filter -D FORWARD -j", forward)
	_ = r.runShell(iptablesPath, "-t filter -F", forward)
	_ = r.runShell(iptablesPath, "-t filter -X", forward)
}

// iptablesMarkRoutes stands right before the rule that sends marked packets to
// the tunnel, at the same priority. Directly connected networks stay direct,
// as they do in nftables by address sets, but for DNS.
func (t *NativeTun) iptablesMarkRoutes(priority int, inputMark uint32, family int) []*netlink.Rule {
	dns := netlink.NewRule()
	dns.Priority = priority
	dns.Mark = inputMark
	dns.MarkSet = true
	dns.Dport = netlink.NewRulePortRange(53, 53)
	dns.Table = t.options.IPRoute2TableIndex
	dns.Family = family
	connected := netlink.NewRule()
	connected.Priority = priority
	connected.Mark = inputMark
	connected.MarkSet = true
	connected.Table = unix.RT_TABLE_MAIN
	connected.SuppressPrefixlen = 0
	connected.Family = family
	return []*netlink.Rule{dns, connected}
}
