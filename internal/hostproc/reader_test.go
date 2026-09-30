package hostproc

import "testing"

func TestCgroupMembershipRequiresPathBoundariesAndControllers(t *testing.T) {
	for _, tt := range []struct {
		raw, ref string
		want     bool
	}{
		{"0::/agent/sub", "0::/agent", true},
		{"0::/agent-other", "0::/agent", false},
		{"0::/agent", "0::/", false},
		{"1:cpu:/agent\n2:memory:/other", "1:cpu:/agent\n2:memory:/agent", false},
		{"1:cpu:/agent/sub\n2:memory:/agent", "1:cpu:/agent\n2:memory:/agent", true},
	} {
		if got := InCgroup(tt.raw, tt.ref); got != tt.want {
			t.Fatalf("%q in %q: %t", tt.raw, tt.ref, got)
		}
	}
}
