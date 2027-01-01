package tun

import (
	"errors"

	"github.com/sagernet/sing-tun/internal/winfw"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

func fixWindowsFirewall() error {
	absPath, err := firewallApplicationPath() // lx: SPEC 224
	if err != nil {
		return err
	}
	rule := winfw.FWRule{
		Name:            "sing-tun (" + absPath + ")",
		ApplicationName: absPath,
		Enabled:         true,
		Protocol:        winfw.NET_FW_IP_PROTOCOL_TCP,
		Direction:       winfw.NET_FW_RULE_DIR_IN,
		Action:          winfw.NET_FW_ACTION_ALLOW,
		Profiles:        winfw.NET_FW_PROFILE2_ALL,
	}
	_, err = winfw.FirewallRuleAddAdvanced(rule)
	if err != nil {
		return E.Cause(err, absPath) // lx: SPEC 224
	}
	return nil
}

func retryableListenError(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
