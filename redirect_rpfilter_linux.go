package tun

// lx: auto-redirect writes rp_filter=0 into every /proc/sys/net/ipv4/conf
// entry (all, default and each interface) and nothing writes the old values
// back, so reverse path filtering stays off after sing-box stops until the
// next reboot. Remember the values before enableForwarding overwrites them
// and put them back once the last auto-redirect in that network namespace
// closes. A key changed by someone else while we ran is left alone.
// Forwarding and accept_ra stay as upstream leaves them on purpose.
//
// Every change leaves a line in the log: what is about to be zeroed and what
// it was, what came back on close, and that there was nothing to remember
// when every key was 0 already — the trace of a run that was killed before
// it could restore.

import (
	"os"
	"sort"
	"strings"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

// rpFilterConfDir and rpFilterWriteFile are variables for the tests.
var (
	rpFilterConfDir   = "/proc/sys/net/ipv4/conf/"
	rpFilterWriteFile = os.WriteFile
)

type rpFilterNamespace struct {
	owners map[*autoRedirect]struct{}
	saved  map[string]string // conf entry (all, default, eth0) -> value
}

var (
	rpFilterAccess     sync.Mutex
	rpFilterNamespaces = make(map[string]*rpFilterNamespace)
)

func rpFilterPath(name string) string {
	return rpFilterConfDir + name + "/rp_filter"
}

// formatRPFilter prints "all=1, default=1, eth0=2": all and default first,
// the interfaces by name.
func formatRPFilter(values map[string]string) string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	rank := func(name string) int {
		switch name {
		case "all":
			return 0
		case "default":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if rank(names[i]) != rank(names[j]) {
			return rank(names[i]) < rank(names[j])
		}
		return names[i] < names[j]
	})
	pairs := make([]string, 0, len(names))
	for _, name := range names {
		pairs = append(pairs, name+"="+values[name])
	}
	return strings.Join(pairs, ", ")
}

// saveRPFilter runs in the network namespace of the redirect, right before
// enableForwarding disables rp_filter there.
func (r *autoRedirect) saveRPFilter() {
	entries, err := os.ReadDir(rpFilterConfDir)
	if err != nil {
		return
	}
	rpFilterAccess.Lock()
	defer rpFilterAccess.Unlock()
	namespace := rpFilterNamespaces[r.tunOptions.NetNs]
	if namespace == nil {
		namespace = &rpFilterNamespace{
			owners: make(map[*autoRedirect]struct{}),
			saved:  make(map[string]string),
		}
		rpFilterNamespaces[r.tunOptions.NetNs] = namespace
	}
	namespace.owners[r] = struct{}{}
	var read int
	remembered := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if name == r.tunOptions.Name {
			// Our own TUN: NativeTun has just set it to 2 itself and the key goes
			// away with the link. Counting it would hide that all else is 0.
			continue
		}
		if _, loaded := namespace.saved[name]; loaded {
			continue
		}
		content, readErr := os.ReadFile(rpFilterPath(name))
		if readErr != nil {
			continue
		}
		read++
		value := strings.TrimSpace(string(content))
		if value == "0" {
			continue
		}
		namespace.saved[name] = value
		remembered[name] = value
	}
	switch {
	case len(remembered) > 0:
		r.logger.Info("auto_redirect: setting rp_filter to 0 (was: ", formatRPFilter(remembered), ")")
	case len(namespace.saved) == 0 && read > 0:
		// Nothing is remembered in this namespace at all: either the machine
		// runs without reverse path filtering, or an earlier run zeroed the
		// keys and was killed before it could put them back.
		r.logger.Info("auto_redirect: rp_filter is already 0 everywhere, nothing to restore on stop")
	}
}

// restoreRPFilter runs in the network namespace of the redirect on close.
func (r *autoRedirect) restoreRPFilter() {
	rpFilterAccess.Lock()
	defer rpFilterAccess.Unlock()
	namespace := rpFilterNamespaces[r.tunOptions.NetNs]
	if namespace == nil {
		return
	}
	if _, owned := namespace.owners[r]; !owned {
		return
	}
	delete(namespace.owners, r)
	if len(namespace.owners) > 0 {
		return
	}
	delete(rpFilterNamespaces, r.tunOptions.NetNs)
	restored := make(map[string]string)
	changed := make(map[string]string)
	for name, value := range namespace.saved {
		path := rpFilterPath(name)
		// Keys of links that are gone by now fail to open and are skipped.
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if current := strings.TrimSpace(string(content)); current != "0" {
			changed[name] = current
			continue
		}
		err = rpFilterWriteFile(path, []byte(value), 0o644)
		if err != nil {
			r.logger.Warn(E.Cause(err, "auto_redirect: restore rp_filter of ", name, " to ", value))
			continue
		}
		restored[name] = value
	}
	var message []any
	switch {
	case len(restored) > 0:
		message = []any{"auto_redirect: rp_filter restored (", formatRPFilter(restored), ")"}
	case len(changed) > 0:
		message = []any{"auto_redirect: rp_filter not restored"}
	default:
		return
	}
	if len(changed) > 0 {
		message = append(message, "; left alone, changed while running: ", formatRPFilter(changed))
	}
	r.logger.Info(message...)
}
