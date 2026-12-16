//go:build !windows

package baits

import "os"

// lookAt is the file at path's metadata (os.Lstat: on macOS and Linux it
// doesn't open the file, see look.go).
func lookAt(path string) (fileLook, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileLook{}, err
	}
	return fileLook{size: fi.Size(), mod: fi.ModTime(), regular: fi.Mode().IsRegular()}, nil
}
