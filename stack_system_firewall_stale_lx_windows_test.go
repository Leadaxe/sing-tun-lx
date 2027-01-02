package tun

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/internal/winfw"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// lx: SPEC 228. "Not found" counts only on a local disk that is present.
func TestFirewallMissingProgram(t *testing.T) {
	root := realPath(t.TempDir())
	existing := filepath.Join(root, "existing.exe")
	require.NoError(t, os.WriteFile(existing, nil, 0o755))
	require.False(t, isMissingProgram(existing))
	require.True(t, isMissingProgram(filepath.Join(root, "missing.exe")))
	require.True(t, isMissingProgram(filepath.Join(root, "missing directory", "1.0", "missing.exe")))

	target := filepath.Join(root, "target")
	junction := filepath.Join(root, "junction")
	require.NoError(t, os.Mkdir(target, 0o755))
	output, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput()
	require.NoError(t, err, string(output))
	require.True(t, isMissingProgram(filepath.Join(junction, "missing.exe")))
	require.NoError(t, os.Remove(target))
	require.False(t, isMissingProgram(filepath.Join(junction, "missing.exe")), "the target of the junction is absent")

	for letter := 'Z'; letter >= 'D'; letter-- {
		if _, err = os.Stat(string(letter) + `:\`); os.IsNotExist(err) {
			require.False(t, isMissingProgram(string(letter)+`:\directory\missing.exe`), "the disk is absent")
			break
		}
	}
	for _, path := range []string{
		"", "missing.exe", `C:missing.exe`, `\missing.exe`, `C:\`,
		`\\localhost\C$\missing.exe`, `\\?\C:\missing.exe`,
		`\\?\Volume{00000000-0000-0000-0000-000000000000}\missing.exe`,
		filepath.Join(os.Getenv("SystemRoot"), "System32", "missing.exe"),
	} {
		require.False(t, isMissingProgram(path), path)
	}
}

// lx: SPEC 228. Works on the real rules of the machine, so it runs in CI only.
func TestFirewallStaleRules(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("changes the firewall rules of the machine")
	}
	root := realPath(t.TempDir())
	existing := filepath.Join(root, "existing.exe")
	require.NoError(t, os.WriteFile(existing, nil, 0o755))
	missing := func(name string) string {
		return filepath.Join(root, name, "sing-box.exe")
	}
	ruleName := func(path string) string {
		return "sing-tun (" + path + ")"
	}
	add := func(name string, path string, change func(rule *winfw.FWRule)) {
		rule := winfw.FWRule{
			Name:            name,
			ApplicationName: path,
			Enabled:         true,
			Protocol:        winfw.NET_FW_IP_PROTOCOL_TCP,
			Direction:       winfw.NET_FW_RULE_DIR_IN,
			Action:          winfw.NET_FW_ACTION_ALLOW,
			Profiles:        winfw.NET_FW_PROFILE2_ALL,
		}
		if change != nil {
			change(&rule)
		}
		added, err := winfw.FirewallRuleAddAdvanced(rule)
		require.NoError(t, err)
		require.True(t, added, name)
	}
	// The API above does not add a second rule with the same name.
	addSame := func(name string, path string) {
		output, err := exec.Command("powershell", "-NoProfile", "-Command", fmt.Sprintf(
			"New-NetFirewallRule -DisplayName '%s' -Program '%s' -Direction Inbound -Action Allow -Protocol TCP", name, path)).CombinedOutput()
		require.NoError(t, err, string(output))
	}
	// Names of the rules of this test, in the order of the firewall.
	list := func() map[string]int {
		names := make(map[string]int)
		_, err := winfw.FirewallRulesRemove(func(name string) bool {
			return strings.Contains(name, root)
		}, func(rule winfw.FWRule) bool {
			names[strings.ReplaceAll(rule.Name, root, "")+" "+strings.ReplaceAll(rule.ApplicationName, root, "")]++
			return false
		})
		require.NoError(t, err)
		return names
	}
	t.Cleanup(func() {
		_, _ = winfw.FirewallRulesRemove(func(name string) bool {
			return strings.Contains(name, root)
		}, func(winfw.FWRule) bool { return true })
	})
	require.NoError(t, fixWindowsFirewall())

	add(ruleName(missing("kept blocked")), missing("kept blocked"), func(rule *winfw.FWRule) { rule.Action = winfw.NET_FW_ACTION_BLOCK })
	add(ruleName(missing("kept disabled")), missing("kept disabled"), func(rule *winfw.FWRule) { rule.Enabled = false })
	add(ruleName(missing("kept outbound")), missing("kept outbound"), func(rule *winfw.FWRule) { rule.Direction = winfw.NET_FW_RULE_DIR_OUT })
	add(ruleName(missing("kept udp")), missing("kept udp"), func(rule *winfw.FWRule) { rule.Protocol = winfw.NET_FW_IP_PROTOCOL_UDP })
	add(ruleName(existing), existing, nil)
	add("other ("+missing("kept name")+")", missing("kept name"), nil)
	add(ruleName(missing("kept program")), existing, nil)
	add(ruleName(missing("kept no program")), "", nil)
	// Same name, different programs: nobody knows which one Windows removes.
	add(ruleName(missing("kept twin")), missing("kept twin"), nil)
	addSame(ruleName(missing("kept twin")), existing)
	kept := list()

	add(ruleName(missing("1.0")), missing("1.0"), nil)
	add(ruleName(missing("1.1")), missing("1.1"), nil)
	add(ruleName(missing("1.2")), missing("1.2"), nil)
	addSame(ruleName(missing("1.2")), missing("1.2"))
	require.Len(t, list(), len(kept)+3)

	log := new(firewallTestLogger)
	start := time.Now()
	removeStaleFirewallRules(log)
	t.Log("first pass: ", time.Since(start))
	require.Equal(t, kept, list())
	require.Empty(t, log.warnings)
	require.Len(t, log.infos, 1)
	t.Log(log.infos[0])

	log = new(firewallTestLogger)
	start = time.Now()
	removeStaleFirewallRules(log)
	t.Log("second pass: ", time.Since(start))
	require.Equal(t, kept, list())
	require.Empty(t, log.warnings)
	require.Empty(t, log.infos)

	// A program that appears after the rules are listed keeps its rule.
	late := missing("late")
	add(ruleName(late), late, nil)
	asked := 0
	removed, err := winfw.FirewallRulesRemove(func(name string) bool {
		return name == ruleName(late)
	}, func(rule winfw.FWRule) bool {
		asked++
		isMissing := isMissingProgram(rule.ApplicationName)
		if asked == 1 {
			require.True(t, isMissing)
			require.NoError(t, os.Mkdir(filepath.Dir(late), 0o755))
			require.NoError(t, os.WriteFile(late, nil, 0o755))
		}
		return isMissing
	})
	require.NoError(t, err)
	require.Equal(t, 2, asked)
	require.Empty(t, removed)
	require.Len(t, list(), len(kept)+1)

	// A panic in the background ends as a line in the log.
	add(ruleName(missing("panic")), missing("panic"), nil)
	warning := make(chan string, 1)
	startRemoveStaleFirewallRules(&firewallPanicLogger{warning: warning})
	select {
	case message := <-warning:
		require.Contains(t, message, "panic: test")
	case <-time.After(10 * time.Second):
		t.Fatal("no warning about the panic")
	}

	// The rule of the running program is still there: nothing to add.
	current, err := firewallApplicationPath()
	require.NoError(t, err)
	added, err := winfw.FirewallRuleAddAdvanced(winfw.FWRule{Name: ruleName(current)})
	require.NoError(t, err)
	require.False(t, added)
}

type firewallPanicLogger struct {
	logger.Logger
	warning chan string
}

func (l *firewallPanicLogger) Info(...any) {
	panic("test")
}

func (l *firewallPanicLogger) Warn(args ...any) {
	l.warning <- fmt.Sprint(args...)
}

type firewallTestLogger struct {
	logger.Logger
	infos    []string
	warnings []string
}

func (l *firewallTestLogger) Info(args ...any) {
	l.infos = append(l.infos, fmt.Sprint(args...))
}

func (l *firewallTestLogger) Warn(args ...any) {
	l.warnings = append(l.warnings, fmt.Sprint(args...))
}
