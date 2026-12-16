//go:build !windows

package procinfo

import "time"

// CurrentDir is the folder a process runs in ("" where unknown).
func CurrentDir(pid uint32) string { return WorkingDir(pid) }

// Modules would list the libraries loaded in pid: Windows only for now.
func Modules(pid uint32) (files []string, complete bool) { return nil, false }

// ModulesWithin is Windows only for now.
func ModulesWithin(pid uint32, d time.Duration) (files []string, complete bool) { return nil, false }
