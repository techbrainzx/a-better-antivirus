//go:build !windows

package procinfo

import "time"

// freezeOne is how a catch freezes one process: on macOS and Linux the
// freeze is sticky already (pid_suspend; the cgroup freezer), and a thread
// started later is born frozen.
func freezeOne(pid uint32) error { return Suspend(pid) }

// RanAfterFreeze: see the Windows version. Nothing is watched here.
func RanAfterFreeze(pid uint32, createTime int64) (first, last time.Time, times int) { return }

// SettleHold: see the Windows version (nothing to settle here).
func SettleHold(pid uint32) {}
