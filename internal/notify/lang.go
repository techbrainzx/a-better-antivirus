package notify

import (
	"encoding/json"
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

// Language is the language a notification speaks: given, when it's one ABA
// has (the service read it from the app's settings), else the one picked
// in the app's Settings › Display where this process may read it, else the
// system's (English if ABA doesn't have it).
func Language(given string) string {
	if i18n.Supported(given) {
		return given
	}
	if l := PickedLanguage(); l != "" {
		return l
	}
	return i18n.Match(systemLanguages())
}

// PickedLanguage is the language picked in the app's Settings › Display
// ("" for the system's, or when it can't be read here).
func PickedLanguage() string { return pickedIn(appPrefsFile()) }

func pickedIn(path string) string {
	if path == "" {
		return ""
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var p struct {
		Lang string `json:"lang"`
	}
	if json.Unmarshal(b, &p) != nil || !i18n.Supported(p.Lang) {
		return ""
	}
	return p.Lang
}
