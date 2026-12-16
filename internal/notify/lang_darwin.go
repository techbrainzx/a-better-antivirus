package notify

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

const prefsConfigDir = "Library/Application Support"

// systemLanguages are the person's macOS languages, most preferred first.
func systemLanguages() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLanguages").Output()
	if err != nil {
		return nil
	}
	var l []string
	for _, f := range strings.FieldsFunc(string(b), func(r rune) bool { return strings.ContainsRune("(),\"\n\t ", r) }) {
		if f != "" {
			l = append(l, f)
		}
	}
	return l
}
