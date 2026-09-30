package verify

import "testing"

func TestInitialUserNamespaceAloneIsNotANamespaceLeak(t *testing.T) {
	for _, mode := range []string{"", "host", "keep-id"} {
		t.Run(mode, func(t *testing.T) {
			policy, state, host := testSpec(t), hardenedState(), hardenedHost()
			policy.Policy.UsernsMode = mode
			host.Namespaces["user"], host.HostNamespaces["user"] = "user:[1]", "user:[1]"
			if findings := runCheck(t, CheckHostNamespaceLeak, policy, state, host); len(findings) != 0 {
				t.Fatalf("userns equality inferred a leak: %+v", findings)
			}
		})
	}
}
