//go:build linux

package tun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/ranges"
)

func TestIPTablesMark(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "journal")
	iptables := filepath.Join(t.TempDir(), "iptables")
	err := os.WriteFile(iptables, []byte("#!/bin/sh\necho \"$*\" >> "+journal+"\n"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	run := func(options Options) string {
		_ = os.Remove(journal)
		options.Name = "tun0"
		options.AutoRedirectMarkMode = true
		options.AutoRedirectInputMark = DefaultAutoRedirectInputMark
		options.AutoRedirectOutputMark = DefaultAutoRedirectOutputMark
		r := &autoRedirect{
			tunOptions: &options, tableName: "sing-box", customRedirectPort: 1, enableIPv4: true, iptablesPath: iptables,
			outputMarkMask: autoRedirectOutputMarkMask(DefaultAutoRedirectInputMark, DefaultAutoRedirectOutputMark, DefaultAutoRedirectResetMark),
		}
		err := r.setupIPTables()
		if err != nil {
			t.Fatal(err)
		}
		content, _ := os.ReadFile(journal)
		_ = os.Remove(journal)
		r.cleanupIPTables()
		cleanup, _ := os.ReadFile(journal)
		for _, chain := range []string{"mangle -X sing-box-mark-output", "mangle -X sing-box-mark-prerouting", "filter -X sing-box-forward"} {
			if !strings.Contains(string(cleanup), "-t "+chain+"\n") {
				t.Fatal("left behind: ", chain)
			}
		}
		return string(content)
	}
	mark := " -j MARK --set-mark 8227\n" // 0x2023
	plain := run(Options{})
	for _, rule := range []string{
		"-A sing-box-mark-output -m mark --mark 8228/8229 -j RETURN\n",
		"-A sing-box-mark-output" + mark,
		"-A sing-box-mark-prerouting -i tun0 -j RETURN\n",
		"-A sing-box-mark-prerouting -m conntrack --ctdir REPLY -j RETURN\n",
		"-A sing-box-mark-output -d 255.255.255.255 -j RETURN\n",
		"-A sing-box-mark-prerouting -d 255.255.255.255 -j RETURN\n",
		"-A sing-box-mark-prerouting" + mark,
		"-I OUTPUT -j sing-box-mark-output\n",
		"-I PREROUTING -j sing-box-mark-prerouting\n",
	} {
		if !strings.Contains(plain, "-t mangle "+rule) {
			t.Errorf("no rule %q in\n%s", rule, plain)
		}
	}
	if strings.Contains(plain, "FORWARD") {
		t.Error("forwarding is opened on a machine without firewall3: ", plain)
	}
	fw3Dir := t.TempDir()
	err = os.WriteFile(filepath.Join(fw3Dir, "fw3"), []byte("#!/bin/sh\n"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("firewall3", func(t *testing.T) {
		t.Setenv("PATH", fw3Dir+":"+os.Getenv("PATH"))
		if openWrt := run(Options{}); !strings.Contains(openWrt, "-t filter -I FORWARD -j sing-box-forward\n") {
			t.Error(openWrt)
		}
	})
	gateway := run(Options{IncludeInterface: []string{"lan0"}, ExcludeUID: []ranges.Range[uint32]{ranges.New[uint32](5, 7)}})
	if strings.Contains(gateway, "output"+mark) || strings.Contains(gateway, "prerouting"+mark) || !strings.Contains(gateway, "prerouting -i lan0"+mark) {
		t.Error(gateway)
	}
	excluded := run(Options{ExcludeInterface: []string{"lan1"}, ExcludeUID: []ranges.Range[uint32]{ranges.New[uint32](5, 7)}})
	if !strings.Contains(excluded, "output -m owner --uid-owner 5-7 -j RETURN\n") || !strings.Contains(excluded, "prerouting -i lan1 -j RETURN\n") {
		t.Error(excluded)
	}
}
