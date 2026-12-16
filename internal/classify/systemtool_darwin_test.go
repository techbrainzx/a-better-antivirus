package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A typed copy is only let go on with the system's own tools (engine's
// typedtwice.go): Apple's, in the signed system volume.
func TestSystemToolMac(t *testing.T) {
	apple := provenance.Result{Valid: true, Signer: provenance.AppleSigner}
	for _, c := range []struct {
		image string
		sig   provenance.Result
		want  bool
	}{
		{"/usr/bin/rsync", apple, true},
		{"/usr/libexec/rsync/rsync.samba", apple, true},
		{"/bin/cp", apple, true},
		{"/usr/local/bin/rsync", apple, false},
		{"/Users/a/bin/rsync", apple, false},
		{"/usr/bin/rsync", provenance.Result{}, false},
		{"/usr/bin/rsync", provenance.Result{Valid: true, Signer: "Developer ID Application: Someone"}, false},
	} {
		if got := SystemTool(c.image, c.sig); got != c.want {
			t.Errorf("SystemTool(%s, %+v) = %v", c.image, c.sig, got)
		}
	}
}
