package tun

// lx: auto-redirect writes rp_filter=0 into every /proc/sys/net/ipv4/conf
// entry (all, default and each interface) and nothing writes the old values
// back, so reverse path filtering stays off after sing-box stops until the
// next reboot. Remember the values before enableForwarding overwrites them
// and put them back once the last auto-redirect in that network namespace
// closes. A key changed by someone else while we ran is left alone.
// Forwarding and accept_ra stay as upstream leaves them on purpose.

import (
	"os"
	"strings"
	"sync"
)

const rpFilterConfDir = "/proc/sys/net/ipv4/conf/"

type rpFilterNamespace struct {
	owners map[*autoRedirect]struct{}
	saved  map[string]string
}

var (
	rpFilterAccess     sync.Mutex
	rpFilterNamespaces = make(map[string]*rpFilterNamespace)
)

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
	for _, entry := range entries {
		path := rpFilterConfDir + entry.Name() + "/rp_filter"
		if _, loaded := namespace.saved[path]; loaded {
			continue
		}
		content, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		value := strings.TrimSpace(string(content))
		if value == "0" {
			continue
		}
		namespace.saved[path] = value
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
	// Keys of links that are gone by now fail to open and are skipped.
	for path, value := range namespace.saved {
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(content)) != "0" {
			continue
		}
		_ = os.WriteFile(path, []byte(value), 0o644)
	}
}
