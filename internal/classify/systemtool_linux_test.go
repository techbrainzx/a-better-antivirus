package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A typed copy is only let go on with the system's own tools (engine's
// typedtwice.go): a distribution package's, in the system's folders.
func TestSystemToolLinux(t *testing.T) {
	pkg := provenance.Result{Valid: true, Signer: "rsync"}
	for _, c := range []struct {
		image string
		sig   provenance.Result
		want  bool
	}{
		{"/usr/bin/rsync", pkg, true},
		{"/bin/tar", pkg, true},
		{"/home/a/.local/bin/rsync", pkg, false},
		{"/opt/x/rsync", pkg, false},
		{"/usr/bin/rsync", provenance.Result{}, false},
	} {
		if got := SystemTool(c.image, c.sig); got != c.want {
			t.Errorf("SystemTool(%s, %+v) = %v", c.image, c.sig, got)
		}
	}
}
