package notify

import (
	"os"
	"strings"
)

const prefsConfigDir = ".config"

// systemLanguages: the locale settings, as programs read them (LANGUAGE is
// a list).
func systemLanguages() []string {
	var l []string
	if v := os.Getenv("LANGUAGE"); v != "" {
		l = append(l, strings.Split(v, ":")...)
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" && v != "C" && v != "POSIX" {
			l = append(l, v)
		}
	}
	return l
}
