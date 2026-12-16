//go:build !windows

package hosted

// Machine is Windows only: elsewhere a script runtime's script is in its
// command line for all to see, and there's no rundll32.
func Machine(image, cmdline, cwd, userSID string, look bool) *Target { return nil }
