//go:build !windows

package procinfo

// ShellInputOf is Windows only: on macOS and Linux a shell's input and
// terminal are read with the rest of its chain (classify's link).
func ShellInputOf(pid uint32) ShellInput { return ShellInput{} }
