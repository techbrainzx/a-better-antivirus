//go:build !linux

package procinfo

// NoteAtName and NoteRunningAtName: Linux only (see atname_linux.go).
func NoteAtName(pid uint32) {}
func NoteRunningAtName()    {}

// NotedAtNameOf and RestoreAtName: Linux only (see atname_linux.go).
func NotedAtNameOf(pid uint32) (image string, dev, ino uint64, ok bool) { return "", 0, 0, false }
func RestoreAtName(pid uint32, image string, dev, ino uint64) bool      { return false }
