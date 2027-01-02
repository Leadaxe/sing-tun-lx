package tun

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sagernet/sing-tun/internal/winfw"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/windows"
)

const firewallRulePrefix = "sing-tun ("

var staleFirewallAccess sync.Mutex

// lx: SPEC 228. fixWindowsFirewall adds a rule per program path and nothing
// removed it, so a program that starts the core from a new folder after every
// update left a rule for each. This removes the rules of the programs that are
// gone. Windows takes about 15 ms to remove a rule, and traffic does not depend
// on it, so the start does not wait.
func startRemoveStaleFirewallRules(logger logger.Logger) {
	go func() {
		if !staleFirewallAccess.TryLock() {
			return
		}
		defer staleFirewallAccess.Unlock()
		defer func() {
			if r := recover(); r != nil {
				logger.Warn("remove Windows Firewall rules of missing programs: panic: ", r)
			}
		}()
		removeStaleFirewallRules(logger)
	}()
}

func removeStaleFirewallRules(logger logger.Logger) {
	current, err := firewallApplicationPath()
	if err != nil {
		return
	}
	removed, err := winfw.FirewallRulesRemove(func(name string) bool {
		return strings.HasPrefix(strings.ToLower(name), firewallRulePrefix)
	}, func(rule winfw.FWRule) bool {
		return isOwnFirewallRule(rule) &&
			!strings.EqualFold(rule.ApplicationName, current) &&
			isMissingProgram(rule.ApplicationName)
	})
	if len(removed) > 0 {
		logger.Info("removed Windows Firewall rules of missing programs: ", strings.Join(common.Map(removed, func(rule winfw.FWRule) string {
			return rule.ApplicationName
		}), ", "))
	}
	if err != nil {
		logger.Warn(E.Cause(err, "remove Windows Firewall rules of missing programs"))
	}
}

// lx: SPEC 228. A rule as fixWindowsFirewall makes it. One that was disabled or
// turned into a blocking one is somebody's decision and stays.
func isOwnFirewallRule(rule winfw.FWRule) bool {
	return strings.EqualFold(rule.Name, firewallRulePrefix+rule.ApplicationName+")") &&
		rule.Enabled &&
		rule.Protocol == winfw.NET_FW_IP_PROTOCOL_TCP &&
		rule.Direction == winfw.NET_FW_RULE_DIR_IN &&
		rule.Action == winfw.NET_FW_ACTION_ALLOW
}

// lx: SPEC 228. Reports true only if Windows answers that there is no such file
// on a local disk that is present. An absent disk gives the same "not found",
// so the disk is checked separately: the root of its letter, or, for a volume
// mounted into a folder, the nearest folder that exists must open.
func isMissingProgram(path string) bool {
	if len(path) < 4 || path[1:3] != `:\` {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return false
	}
	// A 32-bit core sees another folder under this name.
	systemDirectory, err := windows.GetSystemDirectory()
	if err != nil || strings.HasPrefix(strings.ToLower(path), strings.ToLower(systemDirectory)+`\`) {
		return false
	}
	_, err = os.Lstat(path)
	if !isNotFound(err) {
		return false
	}
	directory := filepath.Dir(path)
	for {
		_, err = os.Lstat(directory)
		if err == nil {
			break
		}
		if !isNotFound(err) || len(directory) <= 3 {
			return false
		}
		directory = filepath.Dir(directory)
	}
	info, err := os.Stat(directory)
	return err == nil && info.IsDir()
}

func isNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}
