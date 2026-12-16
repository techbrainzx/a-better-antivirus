//go:build linux || darwin

package notify

import (
	"os"
	"os/user"
	"path/filepath"
)

func appPrefsFile() string {
	if os.Geteuid() == 0 {
		return ""
	}
	u, err := user.Current()
	if err != nil || u.HomeDir == "" || u.HomeDir == "/" {
		return ""
	}
	return filepath.Join(u.HomeDir, prefsConfigDir, "ABA", "app-prefs.json")
}
