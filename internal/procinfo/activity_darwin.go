package procinfo

import (
	"encoding/binary"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Activity is how much CPU time each running process has used so far, and
// how many times its threads were switched, summed over all processes (both
// only grow; compare two readings). From proc_info's task info, what
// Activity Monitor reads.
func Activity() (cpu map[uint32]time.Duration, switches uint64, err error) {
	pids, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, 0, err
	}
	cpu = make(map[uint32]time.Duration, len(pids))
	buf := make([]byte, procTaskInfoSize)
	for _, k := range pids {
		pid := int(k.Proc.P_pid)
		if pid <= 0 {
			continue
		}
		n, err := procInfo(procInfoCallPidinfo, pid, procPidTaskInfo, 0, buf)
		if err != nil || n < procTaskInfoSize {
			continue
		}
		user := binary.LittleEndian.Uint64(buf[16:])
		sys := binary.LittleEndian.Uint64(buf[24:])
		cpu[uint32(pid)] = machTime(user + sys)
		switches += uint64(binary.LittleEndian.Uint32(buf[80:]))
	}
	return cpu, switches, nil
}

// proc_taskinfo (sys/proc_info.h): virtual and resident size, total user and
// system time (Mach time units), ..., pti_csw (context switches) at 80.
const (
	procPidTaskInfo  = 4
	procTaskInfoSize = 96
)

// machTime converts Mach time units to a duration: nanoseconds on Intel,
// 125/3 ns per unit on Apple silicon (mach_timebase_info's fixed answer
// there).
func machTime(units uint64) time.Duration {
	if runtime.GOARCH == "arm64" {
		return time.Duration(units * 125 / 3)
	}
	return time.Duration(units)
}
