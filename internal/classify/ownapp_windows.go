package classify

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// ownApp: see OwnApp.
func (c *Classifier) ownApp(image string, sig provenance.Result) bool {
	if c.Env.WinDir != "" && paths.Under(image, c.Env.WinDir) || windowsComponent(sig) {
		return false
	}
	return windowedPE(image)
}

// windowsComponent: sig is that of Windows' own programs, by the system's
// catalog or signed as "Microsoft Windows": a copy anywhere, renamed or
// not, is still one (the catalog vouches for the file by its hash).
func windowsComponent(sig provenance.Result) bool {
	return sig.Catalog || strings.HasPrefix(strings.ToLower(sig.Signer), "microsoft windows")
}
