package notify

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// AppAvailable reports whether the desktop app is installed and can run
// (the machine-wide WebView2 runtime it pins to is there).
func AppAvailable() bool {
	if fi, err := os.Stat(paths.InstalledApp()); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	_, err := appsec.ResolveRuntime()
	return err == nil
}

// openAlertWindow opens the desktop app on alert a, as administrator (Windows
// asks), when the app is available. It reports whether that's taken care
// of: the app opened, or the person said no to Windows' prompt (then
// nothing else opens either).
func openAlertWindow(a *alerts.Alert) (handled bool, err error) {
	if !AppAvailable() {
		return false, nil
	}
	err = RunElevated(paths.InstalledApp(), "--alert", a.ID)
	if err == nil || errors.Is(err, windows.ERROR_CANCELLED) {
		return true, nil
	}
	return false, err
}
