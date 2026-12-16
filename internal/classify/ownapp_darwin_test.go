package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// An app in its own right on macOS: a signed bundle's main program in
// /Applications; never one in ~/Applications, a folder anything running as
// you can put a signed bundle in.
func TestAMacAppInItsOwnRight(t *testing.T) {
	c := &Classifier{}
	sig := provenance.Result{Signed: true, Valid: true, Signer: "Developer ID Application: Some Maker (ABCDE12345)", ID: "com.example.viewer"}
	if c.OwnApp("/Users/a/Applications/Viewer.app/Contents/MacOS/Viewer", sig) {
		t.Error("a signed app in ~/Applications: taken for an app in its own right")
	}
	if c.OwnApp("/Applications/Viewer.app/Contents/MacOS/Viewer", provenance.Result{Signed: true}) {
		t.Error("an app whose signature isn't valid: taken for one")
	}
}
