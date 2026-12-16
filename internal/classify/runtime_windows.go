package classify

import (
	"path/filepath"
	"strings"
)

// Runtime reports whether name is an interpreter (python.exe, node.exe):
// what it does is the script it runs. (ScriptHost also counts the tools
// that read whatever they're told, findstr or certutil.)
func Runtime(name string) bool { return runtimes[toolName(strings.ToLower(filepath.Base(name)))] }
