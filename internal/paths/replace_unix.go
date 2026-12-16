//go:build !windows

package paths

import "os"

func replacePrivateFile(tmp, dest string) error { return os.Rename(tmp, dest) }
