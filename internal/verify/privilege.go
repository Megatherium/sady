package verify

import (
	"context"
	"strconv"
	"strings"

	"github.com/sloth/sady/internal/finding"
)

// CheckIdentity reports which user the workload runs as. An empty Config.User
// means "whatever the image says", which is root for most images, and root
// inside the container is a much more useful starting point for an escape
// attempt than an unprivileged uid.
var CheckIdentity = CheckFunc{
	CheckName: "identity.user",
	Cat:       finding.CategoryIdentity,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		st, p := in.State, in.Spec.Policy
		if !p.NonRoot() {
			return nil
		}
		user := strings.TrimSpace(st.User)
		switch {
		case user == "":
			return []finding.Finding{{
				Severity: finding.High,
				Title:    "container runs as the image default user, which is usually root",
				Detail:   "set spec.user to a non-zero uid so a compromise does not start from container-root",
				Resource: st.Image,
				Evidence: map[string]string{"config.user": "", "image": st.Image},
			}}
		case isRootUser(user):
			return []finding.Finding{{
				Severity: finding.High,
				Title:    "container runs as root",
				Detail:   "container-root is a mapped unprivileged host uid under rootless podman, but every escape primitive becomes reachable",
				Resource: st.Image,
				Evidence: map[string]string{"config.user": user},
			}}
		}
		return nil
	},
}

func isRootUser(user string) bool {
	name, _, found := strings.Cut(user, ":")
	if !found {
		name = user
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "0", "root", "0.0":
		return true
	}
	if uid, err := strconv.Atoi(name); err == nil && uid == 0 {
		return true
	}
	return false
}

// CheckPrivileged reports the single most damaging container flag.
var CheckPrivileged = CheckFunc{
	CheckName: "privilege.privileged",
	Cat:       finding.CategoryPrivilege,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if !in.State.Privileged {
			return nil
		}
		return []finding.Finding{{
			Severity: finding.Critical,
			Title:    "container is privileged",
			Detail:   "a privileged container has effectively full host access; the workload's confinement is void",
			Resource: in.State.Name,
			Evidence: map[string]string{"hostconfig.privileged": "true"},
		}}
	},
}

// CheckCapabilities reports capabilities the workload kept that the policy
// does not allow, separating "forbidden, an escape primitive" from
// "unexpected, probably a default we should tighten".
var CheckCapabilities = CheckFunc{
	CheckName: "privilege.capabilities",
	Cat:       finding.CategoryPrivilege,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		p := in.Spec.Policy
		allowed := capSet(p.AllowedCapabilities)
		forbidden := capSet(p.ForbiddenCapabilities)
		held := effectiveCaps(in)

		var out []finding.Finding
		var unexpected []string
		for _, c := range held {
			switch {
			case forbidden[c]:
				out = append(out, finding.Finding{
					Severity: finding.Critical,
					Title:    "workload holds forbidden capability " + c,
					Detail:   "this capability is a direct escape primitive and should be dropped entirely",
					Resource: c,
					Evidence: map[string]string{"capability": c, "source": "effective"},
				})
			case !allowed[c]:
				unexpected = append(unexpected, c)
			}
		}
		if len(unexpected) > 0 {
			sortStrings(unexpected)
			out = append(out, finding.Finding{
				Severity: finding.Medium,
				Title:    "workload holds capabilities outside the allowlist: " + strings.Join(unexpected, " "),
				Detail:   "an agent workload rarely needs these; add them to spec.policy.allowed_capabilities if it really does",
				Resource: "capabilities",
				Evidence: map[string]string{"unexpected": strings.Join(unexpected, " ")},
			})
		}
		// A capability the engine was told to add but that is not effective
		// is not a containment problem, so it is not reported here.
		return out
	},
}

// CheckNoNewPrivileges reports a missing no-new-privileges setting, which
// would let a setuid binary inside the container regain privileges.
var CheckNoNewPrivileges = CheckFunc{
	CheckName: "privilege.no_new_privileges",
	Cat:       finding.CategoryPrivilege,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		p := in.Spec.Policy
		if !p.NoNewPrivs() || in.State.NoNewPrivileges {
			return nil
		}
		return []finding.Finding{{
			Severity: finding.High,
			Title:    "no-new-privileges is not set",
			Detail:   "without it, a setuid binary or file-capability executable can regain privilege inside the container",
			Resource: in.State.Name,
			Evidence: map[string]string{"securityopt": strings.Join(in.State.SecurityOptions, " ")},
		}}
	},
}

// CheckSeccomp reports a missing or disabled seccomp filter.
var CheckSeccomp = CheckFunc{
	CheckName: "privilege.seccomp",
	Cat:       finding.CategoryPrivilege,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if in.State.SeccompProfile != "" {
			return nil
		}
		// Podman applies a default seccomp profile even when it is not
		// listed, so only warn when the spec asked for an explicit one.
		if in.Spec.Policy.SeccompProfile == "" {
			return []finding.Finding{{
				Severity: finding.Low,
				Title:    "no seccomp profile is recorded on the container",
				Detail:   "podman's default profile usually still applies, but it is not visible in inspect; set spec.policy.seccomp_profile explicitly to make it auditable",
				Resource: in.State.Name,
			}}
		}
		return []finding.Finding{{
			Severity: finding.Medium,
			Title:    "the requested seccomp profile is not active",
			Detail:   "spec.policy.seccomp_profile=" + in.Spec.Policy.SeccompProfile + " is not present in the container's security options",
			Resource: in.State.Name,
			Evidence: map[string]string{"securityopt": strings.Join(in.State.SecurityOptions, " ")},
		}}
	},
}

// CheckAppArmor reports an unconfined AppArmor profile.
var CheckAppArmor = CheckFunc{
	CheckName: "privilege.apparmor",
	Cat:       finding.CategoryPrivilege,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		profile := in.State.AppArmorProfile
		switch {
		case profile == "unconfined":
			return []finding.Finding{{
				Severity: finding.High,
				Title:    "AppArmor profile is unconfined",
				Detail:   "an explicitly unconfined profile is a deliberate downgrade of the container's LSM confinement",
				Resource: in.State.Name,
				Evidence: map[string]string{"apparmor": profile},
			}}
		case profile == "":
			// On distros without AppArmor, or when the LSM is disabled,
			// this is expected; note it once at info level.
			return []finding.Finding{{
				Severity: finding.Info,
				Title:    "no AppArmor profile applied",
				Detail:   "expected where AppArmor is not enabled on the host; on an AppArmor host this means the workload is unconfined",
				Resource: in.State.Name,
			}}
		}
		return nil
	},
}

// CheckSELinux reports an unconfined SELinux label.
var CheckSELinux = CheckFunc{
	CheckName: "privilege.selinux",
	Cat:       finding.CategoryPrivilege,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if !in.Spec.Policy.SELinuxEnabled() {
			return nil
		}
		label := in.State.SELinuxLabel
		switch {
		case label == "":
			return []finding.Finding{{
				Severity: finding.Medium,
				Title:    "container has no SELinux process label",
				Detail:   "the process label could not be read; on a SELinux host the workload may be running as init_t, which is unconfined",
				Resource: in.State.Name,
			}}
		case strings.HasPrefix(label, "unconfined"):
			return []finding.Finding{{
				Severity: finding.High,
				Title:    "SELinux label is unconfined",
				Detail:   "label " + label + " gives the workload the same MAC access as the host's init domain",
				Resource: in.State.Name,
				Evidence: map[string]string{"processlabel": label},
			}}
		case !strings.HasPrefix(label, "system_u:system_r:container_t") && !strings.HasPrefix(label, "system_u:system_r:container"):
			return []finding.Finding{{
				Severity: finding.Low,
				Title:    "unexpected SELinux process label",
				Detail:   "label " + label + " is not a container_t-style label; confirm the intended confinement type is in effect",
				Resource: in.State.Name,
				Evidence: map[string]string{"processlabel": label},
			}}
		}
		return nil
	},
}

// CheckResourceLimits reports missing resource ceilings. Not an escape
// primitive, but a fork bomb inside a shared kernel is a host problem.
var CheckResourceLimits = CheckFunc{
	CheckName: "runtime.resource_limits",
	Cat:       finding.CategoryRuntime,
	Fn: func(_ context.Context, in Input) []finding.Finding {
		if in.State.PidsLimit <= 0 {
			return []finding.Finding{{
				Severity: finding.Low,
				Title:    "no pid limit set",
				Detail:   "an unbounded process count in a container sharing the host kernel is a denial-of-service surface",
				Resource: in.State.Name,
			}}
		}
		return nil
	},
}

func effectiveCaps(in Input) []string {
	caps := in.State.EffectiveCaps
	if len(caps) == 0 {
		caps = in.State.BoundingCaps
	}
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		out = append(out, normalizeCap(c))
	}
	return out
}

func capSet(list []string) map[string]bool {
	out := make(map[string]bool, len(list))
	for _, c := range list {
		out[normalizeCap(c)] = true
	}
	return out
}

func normalizeCap(c string) string {
	c = strings.ToUpper(strings.TrimSpace(c))
	if !strings.HasPrefix(c, "CAP_") {
		c = "CAP_" + c
	}
	return c
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
