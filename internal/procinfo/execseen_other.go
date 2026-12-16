//go:build !linux

package procinfo

// ExeChanged: only Linux lets a process change which file /proc names as
// its program (see execseen_linux.go).
func ExeChanged(pid uint32) string { return "" }
