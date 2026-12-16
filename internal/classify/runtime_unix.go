//go:build !windows

package classify

import (
	"path/filepath"
	"strings"
)

// Runtime reports whether name is an interpreter or a shell (python, node,
// bash): what it does is the script it runs. (ScriptHost also counts the
// tools that read whatever they're told, cat or curl.)
func Runtime(name string) bool {
	k, ok := kinds[toolName(strings.ToLower(filepath.Base(name)))]
	return ok && (k == kindInterp || k == kindShell)
}
