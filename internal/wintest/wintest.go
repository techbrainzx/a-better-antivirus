// Package wintest is for tests that need a real Windows: under Wine
// (scripts/wintest.sh, which sets ABA_UNDER_WINE=1) they skip themselves
// and say what they need. Only tests import it.
package wintest

import (
	"os"
	"testing"
)

// UnderWine is whether the tests run under scripts/wintest.sh.
func UnderWine() bool { return os.Getenv("ABA_UNDER_WINE") == "1" }

// NeedsWindows skips t under Wine: why is what Wine doesn't have.
func NeedsWindows(t testing.TB, why string) {
	t.Helper()
	if UnderWine() {
		t.Skip("needs a real Windows, not Wine: " + why)
	}
}
