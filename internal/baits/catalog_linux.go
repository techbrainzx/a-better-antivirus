package baits

// Linux's part of what isn't the same on every system. Where the Linux baits
// go, and why those, is in the bait places file (bait-places.txt).

import "github.com/vulnix0x4/a-better-antivirus/internal/provenance"

// adminOnly reports whether path is somewhere only root can write to: what's
// there was installed, not dropped by a program running as you.
func adminOnly(path string) bool {
	ok, _ := provenance.RootOnly(path)
	return ok
}

// programFiles: there's no Program Files on Linux.
var programFiles = func() (string, string) { return "", "" }

// syncedNote: no folder of the person's is kept in sync with a cloud by the
// system itself.
func syncedNote(dir string) string { return "" }

// appProgram: a marker is the program itself here (macOS's app bundles:
// catalog_darwin.go).
func appProgram(path string) string { return path }
