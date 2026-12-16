package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// For the engine's second strike (strike.go there): who has every reason
// to talk to a place stealers send what they take to.

// GenuineApp reports whether image, signed as sig, is the genuine app bait
// imitates: its program's name, its signer and where it installs, the way
// a read of its own decoy is judged.
func (c *Classifier) GenuineApp(image string, bait Bait, sig provenance.Result) bool {
	if image == "" || !sig.Valid || bait.OwnerSigner == "" {
		return false
	}
	name := toolName(strings.ToLower(filepath.Base(image)))
	return contains(bait.OwnerExes, name) && provenance.SignedBy(sig.Signer, bait.OwnerSigner) && c.installedAt(image, bait.OwnerDirs)
}

// WebBrowser reports whether image, signed as sig, is a genuine web
// browser (see readers.go: by its signer, or on Linux by the package that
// owns it in a folder only root can write to). A browser talks to every
// site there is.
func (c *Classifier) WebBrowser(image string, pid uint32, sig provenance.Result) bool {
	return c.readerOf(image, pid, &sig).kind == readerBrowser || webNetworkProcess(image, sig)
}
