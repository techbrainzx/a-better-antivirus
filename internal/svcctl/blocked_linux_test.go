package svcctl

import (
	"strings"
	"testing"
)

// `aba service restart` stops nothing when systemd wouldn't start ABA
// again, or not with the computer: the unit file gone, masked, disabled.
// Enabled (or started by something else: static, indirect) is fine.
func TestBlockedBy(t *testing.T) {
	for _, c := range []struct{ load, state, want string }{
		{"loaded", "enabled", ""},
		{"loaded", "enabled-runtime", ""},
		{"loaded", "static", ""},
		{"loaded", "indirect", ""},
		{"", "", ""}, // can't tell: the start itself will say
		{"not-found", "", "unit file is missing"},
		{"masked", "masked", "masked"},
		{"loaded", "masked-runtime", "masked"},
		{"loaded", "disabled", "disabled in systemd"},
	} {
		err := blockedBy(c.load, c.state)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s/%s: %v", c.load, c.state, err)
		}
	}
}
