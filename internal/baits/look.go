package baits

import (
	"errors"
	"os"
	"time"
)

// A look at a file that never opens it (lookAt): what its folder says
// about it, its size, its time and whether it's a plain file.
//
// The checks that only ask whether something is there, or whether a bait is
// still as ABA left it (taken, Plan, ReplantableShown), must never open the
// file: it may be a bait, or a store of your real secrets, and the program
// that opens one is judged. os.Lstat doesn't open a file on macOS or Linux,
// but on Windows it does (for the file's attributes only), and Windows' file
// events don't say what an open was for: a bait whose guard is down for a
// moment (a reader frozen with it open) is covered by the fast watch, which
// takes every open of it for a read. The final Windows run (2026-12-15):
// the desktop app, looking at the baits just caught to offer planting them
// again, was "heard" opening keepass.kdbx and WinSCP.ini dozens of times,
// judged each time, and frozen once as "Possible stealer: aba-app.exe
// opened your bait"; its look at Chrome's Local State and your SSH and
// Kubernetes files (whether those names are taken) was "aba-app.exe read
// your Kubernetes login". On Windows lookAt reads the folder's entry for the
// file instead (FindFirstFile: the folder is opened, not the file).
type fileLook struct {
	size    int64
	mod     time.Time
	regular bool
}

// exists reports whether something is at path (a file, a folder, a link),
// without opening it.
func exists(path string) bool {
	_, err := lookAt(path)
	return err == nil
}

// gone reports whether nothing is at path (an error that isn't "not there"
// is something there that can't be looked at).
func gone(path string) bool {
	_, err := lookAt(path)
	return errors.Is(err, os.ErrNotExist)
}
