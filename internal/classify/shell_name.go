package classify

import (
	"path/filepath"
	"strings"
)

// IsShell reports whether image is a command shell (cmd, PowerShell,
// bash, zsh…), by its file name: for words only ("the command window that
// ran it"), never for a verdict.
func IsShell(image string) bool {
	n := filepath.Base(image)
	return shellNames[strings.ToLower(n)] || shellNames[n]
}
