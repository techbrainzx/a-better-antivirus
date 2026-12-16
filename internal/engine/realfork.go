package engine

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// unsignedOwner says why image is the genuine app whose data this is, for
// an app its maker doesn't sign (ref.OwnerInstalled: LibreWolf on Windows),
// "" if it isn't. All of:
//
//   - it carries no signature at all (a broken one is no excuse);
//   - it has the app's program name and sits in the app's own install
//     folder (never anywhere in Program Files, never a name alone);
//   - that folder is one only an administrator can write to;
//   - it keeps the gentle treatment for installed software: an installer
//     registered it, or it has been there for days, and it isn't named like
//     a system program, wasn't started by a program nobody vouches for, and
//     isn't a newcomer in another product's folder (classify: installed.go).
func unsignedOwner(cls *classify.Classifier, sig provenance.Result, image string, pid uint32, ref classify.Bait) string {
	if sig.Signed || sig.Valid || len(ref.OwnerDirs) == 0 || !underAny(image, ref.OwnerDirs) {
		return ""
	}
	name := strings.ToLower(filepath.Base(image))
	own := false
	for _, x := range ref.OwnerExes {
		own = own || strings.EqualFold(x, name)
	}
	if !own || cls.UserWritable(image) || cls.UntrustedInstall(image, pid) {
		return ""
	}
	return "the app's own program (a build its maker doesn't sign), installed where it installs"
}
