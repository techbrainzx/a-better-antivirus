package notify

import (
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// appPrefsFile is the app's prefs (in its admin-only folder: the service
// reads it and passes the language on; the notify command, as the person,
// usually can't).
func appPrefsFile() string { return filepath.Join(paths.AppDir(), "prefs.json") }

// systemLanguages are the person's Windows display languages, most
// preferred first.
func systemLanguages() []string {
	l, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil {
		return nil
	}
	return l
}
