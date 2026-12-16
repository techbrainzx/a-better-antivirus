package service

// ranLook is what is known, on macOS, about a running process and the file
// at its program's path, for ranIsFile.
type ranLook struct {
	// RunCD is the kernel's fingerprint (CDHash) of the code the process
	// runs ("" unknown or unsigned). FileCDs are the fingerprints of the code
	// in the file at its path (none: unsigned, a script, unreadable).
	RunCD   string
	FileCDs []string
	// MapKnown: the files the process has mapped as code were read; Mapped:
	// the file at its path (by device and inode) is one of them.
	MapKnown, Mapped bool
	// ModAfter: the file's contents changed (mtime) after the process
	// started. ChgAfter: anything about it changed (ctime: also a tag macOS
	// adds, a permission change, a rename) after the process started.
	ModAfter, ChgAfter bool
}

// ranIsFile: the file at the path is the code the process runs. The
// kernel's word goes first, by what is the same, never by when the file
// last changed (re-check of the final candidate on the Mac, row 6+: macOS
// tags a program signed as a "Developer ID" one the first time it runs,
// which moves its change time past the start; the program "Kill it" ended
// then had no fingerprint kept, and started again from the same file it
// ran and read a bait):
//
//   - Both fingerprints known: the same code, or not (a program swapped
//     for Node's signed binary while it ran is not Node: row 6).
//   - Else the files it has mapped as code: the very file (same device and
//     inode) whose contents haven't changed since the start. A file swapped
//     in by a rename or a copy is another inode; one written over in place
//     changed after the start.
//   - Else, as before: nothing about the file changed after the start.
func ranIsFile(l ranLook) bool {
	if l.RunCD != "" && len(l.FileCDs) > 0 {
		for _, h := range l.FileCDs {
			if h == l.RunCD {
				return true
			}
		}
		return false
	}
	if l.MapKnown {
		return l.Mapped && !l.ModAfter
	}
	return !l.ChgAfter
}
