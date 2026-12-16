package provenance

import (
	"errors"
	"testing"
)

// Mac re-check 2026-12-15, row 1: only Gatekeeper's "accepted, Notarized
// Developer ID" counts as notarised (startup alert's vendor updater rule).
func TestNotarizedAnswer(t *testing.T) {
	for _, tc := range []struct {
		out  string
		err  error
		want bool
	}{
		{"/Applications/Google Chrome.app: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Google LLC (EQHXZ8M8AV)", nil, true},
		{"x.app: accepted\nsource=Developer ID\norigin=Developer ID Application: Someone (ABCDE12345)", nil, false},
		{"x.app: rejected\nsource=Unnotarized Developer ID", errors.New("exit status 3"), false},
		{"x.app: rejected (the code is valid but does not seem to be an app)\nsource=Notarized Developer ID", errors.New("exit status 3"), false},
		{"x.app: CSSMERR_TP_CERT_REVOKED\nsource=Notarized Developer ID revoked", nil, false},
		{"", errors.New("signal: killed"), false},
	} {
		if got := notarizedAnswer(tc.out, tc.err); got != tc.want {
			t.Errorf("notarizedAnswer(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}
}
