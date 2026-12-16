//go:build !windows

package baits

import "os"

// PlainDir: fi (from os.Lstat) is a folder of its own, not a link to one.
func PlainDir(fi os.FileInfo) bool {
	return fi != nil && fi.Mode().Type() == os.ModeDir
}
