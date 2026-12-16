package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/provenance"

// ownApp: see OwnApp.
func (c *Classifier) ownApp(image string, sig provenance.Result) bool {
	return sig.ID != "" && !inSystem(image) && installedApp(image) && bundleMain(image)
}
