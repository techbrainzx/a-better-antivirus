package paths

import (
	"os"
	"path/filepath"
)

// WritePrivateAtomic replaces path with a complete owner-only file. Concurrent
// writers each get their own temporary file in the destination directory.
func WritePrivateAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = replacePrivateFile(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
