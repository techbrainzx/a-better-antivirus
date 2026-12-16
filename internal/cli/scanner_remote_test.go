package cli

import "testing"

// "This is my scanner" is never said while someone is connected to this
// computer remotely: a scammer on AnyDesk could walk the person through
// "yes" and the administrator prompt. Part D (the combined build) has that
// check for `aba trust`; it isn't on this branch.
//
// COMBINE: call part D's remote-session check in trustScanner right after
// requireAdmin (as D does for trustCmd), then remove the Skip below and
// make this pass: with a remote session faked through D's hook, trustScanner
// returns an error that says someone is connected remotely, and nothing is
// added to the ignore rules (no addIgnore call, the alert unchanged).
func TestTrustScannerRefusedWhileSomeoneIsConnectedRemotely(t *testing.T) {
	t.Skip("COMBINE: needs part D's remote-session check (not on this branch); see the comment above")
}
