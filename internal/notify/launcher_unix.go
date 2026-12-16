//go:build linux || darwin

package notify

import (
	"os"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// AppAvailable reports whether the desktop app is installed.
func AppAvailable() bool {
	fi, err := os.Stat(paths.InstalledApp())
	return err == nil && fi.Mode().IsRegular()
}

// openAlertWindow opens the desktop app on alert a, when it's installed: it asks
// for an administrator's password itself (--elevate), as on Windows. It
// reports whether that's taken care of.
func openAlertWindow(a *alerts.Alert) (bool, error) {
	if !AppAvailable() {
		return false, nil
	}
	cmd := appCommand(paths.InstalledApp(), "--elevate", "--alert", a.ID)
	cmd.Dir = "/"
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	go cmd.Wait()
	return true, nil
}

// detailsLabel is the "Details" button's words, when w has it.
func detailsLabel(w Words) string {
	if w.Alert == "" {
		return ""
	}
	for _, b := range w.Buttons {
		if b.Kind == ButtonDetails {
			return b.Label
		}
	}
	return ""
}
