package verify

import (
	"github.com/sloth/sady/internal/hostproc"
)

// Prober observes host-side state for a container's init process.
type Prober interface {
	Observe(pid int) Host
}

// ProcProber reads /proc directly. It is the default and the only prober
// needed when the monitor runs on the host that owns the container.
type ProcProber struct{}

var _ Prober = ProcProber{}

// Observe implements Prober. Every probe is attempted independently so a
// single failure (a process that exited mid-read) does not discard the rest.
func (ProcProber) Observe(pid int) Host {
	h := Host{Available: true}
	ns, err := hostproc.Namespaces(pid)
	if err != nil {
		h.Reason = "namespaces: " + err.Error()
	} else {
		h.Namespaces = ns
	}
	if hostNS, viaSelf, err := hostproc.HostNamespaces(); err == nil {
		h.HostNamespaces = hostNS
		h.HostReference = "pid-1"
		if viaSelf {
			// The reference point is the monitor's own namespaces, which is
			// still the host as far as the container is concerned.
			h.HostReference = "monitor-process"
		}
	} else if h.Reason == "" {
		h.Reason = "host namespaces: " + err.Error()
	}
	if creds, err := hostproc.CredentialsOf(pid); err == nil {
		h.Credentials = &creds
	} else if h.Reason == "" {
		h.Reason = "credentials: " + err.Error()
	}
	if mounts, err := hostproc.Mounts(pid); err == nil {
		h.Mounts = mounts
	} else if h.Reason == "" {
		h.Reason = "mounts: " + err.Error()
	}
	if cg, err := hostproc.CgroupOf(pid); err == nil {
		h.Cgroup = cg
	} else if h.Reason == "" {
		h.Reason = "cgroup: " + err.Error()
	}
	if h.Namespaces == nil && h.Credentials == nil && h.Mounts == nil {
		h.Available = false
		if h.Reason == "" {
			h.Reason = "no host-side facts readable"
		}
	}
	return h
}

// StaticProber returns fixed observations, for tests and for replaying
// recorded inspect output through the same check set.
type StaticProber struct{ H Host }

var _ Prober = StaticProber{}

// Observe implements Prober.
func (s StaticProber) Observe(int) Host { return s.H }
