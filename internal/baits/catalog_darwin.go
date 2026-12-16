package baits

// macOS's part of what isn't the same on every system. Where the Mac baits
// go, and why those, is in the bait places file (bait-places.txt).

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"golang.org/x/sys/unix"
)

// adminOnly reports whether path is somewhere only root can write to: what's
// there was installed, not dropped by a program running as you.
func adminOnly(path string) bool {
	ok, _ := provenance.RootOnly(path)
	return ok
}

// inICloud reports whether iCloud Drive keeps dir in sync: macOS marks the
// folder itself when "Desktop & Documents Folders" is on. (Only the folder's
// own attributes are read, never what's in it.)
func inICloud(dir string) bool {
	if dir == "" {
		return false
	}
	_, err := unix.Getxattr(dir, "com.apple.file-provider-domain-id", nil)
	return err == nil
}

// syncedNote is what Spec.Synced says of a bait planted in dir (a "synced"
// bait of the bait places).
func syncedNote(dir string) string {
	if inICloud(dir) {
		return "iCloud Drive keeps your Desktop and Documents in sync, so these decoys will be uploaded to iCloud and show up on your other Apple devices."
	}
	return ""
}

// programFiles: there's no Program Files on a Mac.
var programFiles = func() (string, string) { return "", "" }

// appProgram is the program a marker stands for: for an app bundle
// (Discord.app), its main program inside (Contents/MacOS/Discord), whose
// signature covers the whole bundle; anything else as it is. The signature
// check is tied to the one file it reads (provenance: candidate 3, step 6),
// and a bundle's folder isn't one: every bundle marker read as "not the
// genuine app" (the final Mac run, 2026-12-15: "/Applications/Discord.app
// isn't the genuine app", and the decoy kept beside the real Discord).
func appProgram(path string) string {
	if !strings.HasSuffix(path, ".app") {
		return path
	}
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
		return path
	}
	macos := filepath.Join(path, "Contents", "MacOS")
	if b, err := os.ReadFile(filepath.Join(path, "Contents", "Info.plist")); err == nil {
		if m := bundleExecutable.FindSubmatch(b); m != nil {
			if x := strings.TrimSpace(string(m[1])); x != "" && !strings.ContainsAny(x, "/\\") && x != ".." {
				return filepath.Join(macos, x)
			}
		}
	}
	// (A binary property list: the app's own name, where it's the usual
	// one; then the one program in the folder.)
	if p := filepath.Join(macos, strings.TrimSuffix(filepath.Base(path), ".app")); regular(p) {
		return p
	}
	if es, err := os.ReadDir(macos); err == nil {
		var only string
		for _, e := range es {
			if e.Type().IsRegular() {
				if only != "" {
					return path
				}
				only = filepath.Join(macos, e.Name())
			}
		}
		if only != "" {
			return only
		}
	}
	return path
}

// bundleExecutable finds CFBundleExecutable in an XML property list.
var bundleExecutable = regexp.MustCompile(`<key>CFBundleExecutable</key>\s*<string>([^<]*)</string>`)

func regular(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}
