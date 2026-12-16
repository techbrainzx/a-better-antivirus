//go:build !(windows && amd64)

package procinfo

// ThreadPC: only on x64 Windows (see threadpc_windows_amd64.go).
func ThreadPC(pid, tid uint32) (uint64, bool) { return 0, false }
