//go:build linux || darwin

package streamer

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"syscall"
)

// file is the setting's file in the person's own settings folder, found
// from the user database (not the environment: started through sudo, HOME
// may be someone else's). "" for root or no home.
func file() string {
	u, err := user.Current()
	if err != nil || u.Uid == "0" || u.HomeDir == "" || u.HomeDir == "/" {
		return ""
	}
	dir := ".config"
	if runtime.GOOS == "darwin" {
		dir = "Library/Application Support"
	}
	return filepath.Join(u.HomeDir, dir, "ABA", "streamer.json")
}

// Load is the person's setting (off when there's none, or it isn't a small
// plain file of theirs).
func Load() Setting { return loadFile(file()) }

func loadFile(p string) Setting {
	if p == "" {
		return Setting{}
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Setting{}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return Setting{}
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return Setting{}
	}
	var s Setting
	b := make([]byte, 4096)
	n, _ := f.Read(b)
	if json.Unmarshal(b[:n], &s) != nil {
		return Setting{}
	}
	return s
}

// Save keeps s as the person's setting, whole or not at all.
func Save(s Setting) error { return saveFile(file(), s) }

func saveFile(p string, s Setting) error {
	if p == "" {
		return os.ErrNotExist
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	// The app and the tray can save concurrently. Each rename must
	// publish only the file that writer finished.
	f, err := os.CreateTemp(filepath.Dir(p), ".streamer-*.new")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
