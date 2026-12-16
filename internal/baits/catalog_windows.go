package baits

// Windows' part of what isn't the same on every system. Where the Windows
// baits go is in the bait places file (bait-places.txt).

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// Program Files, from the machine's settings (not the environment: see
// package sysenv).
func pf() string   { return sysenv.Machine().Defaults().ProgramFiles }
func pf86() string { return sysenv.Machine().Defaults().ProgramFilesX86 }

// programFiles are {program-files} and {program-files-x86} of the bait
// places (a variable so that tests can work out paths of their own).
var programFiles = func() (string, string) { return pf(), pf86() }

// adminOnly reports whether path is somewhere only administrators can write
// to (Program Files): what's there was installed, not dropped by a program
// running as you.
func adminOnly(path string) bool {
	return paths.Under(path, pf()) || paths.Under(path, pf86())
}

// syncedNote: Windows doesn't keep the Desktop or Documents in a cloud by
// itself (OneDrive's folder backup is the person's choice, and its own).
func syncedNote(dir string) string { return "" }

// appProgram: a marker is the program itself here (macOS's app bundles:
// catalog_darwin.go).
func appProgram(path string) string { return path }
