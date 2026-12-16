package procinfo

import (
	"encoding/binary"
	"strings"
	"time"
)

// proc_info flavors for threads (sys/proc_info.h).
const (
	procPidThreadInfo  = 5
	procPidListThreads = 6
	threadInfoSize     = 112 // struct proc_threadinfo
)

var darwinStates = map[int32]string{1: "running", 2: "stopped", 3: "waiting", 4: "waiting (uninterruptible)", 5: "halted"}

// Threads lists pid's threads (proc_info; root or the same user). detail
// adds nothing on macOS.
func Threads(pid uint32, detail bool) ([]ThreadInfo, error) {
	ids := make([]byte, 8*1024)
	n, err := procInfo(procInfoCallPidinfo, int(pid), procPidListThreads, 0, ids)
	if err != nil {
		return nil, err
	}
	var out []ThreadInfo
	buf := make([]byte, threadInfoSize)
	for off := 0; off+8 <= n; off += 8 {
		id := binary.LittleEndian.Uint64(ids[off:])
		if m, err := procInfo(procInfoCallPidinfo, int(pid), procPidThreadInfo, id, buf); err != nil || m < threadInfoSize {
			continue
		}
		user := binary.LittleEndian.Uint64(buf[0:])
		sys := binary.LittleEndian.Uint64(buf[8:])
		state := int32(binary.LittleEndian.Uint32(buf[24:]))
		ti := ThreadInfo{ID: id, CPU: time.Duration(user + sys), Kernel: time.Duration(sys), Suspended: -1,
			Name: strings.TrimRight(string(buf[48:112]), "\x00")}
		if s, ok := darwinStates[state]; ok {
			ti.State = s
		}
		out = append(out, ti)
	}
	return out, nil
}

// ModuleMap: not read on macOS.
func ModuleMap(pid uint32) []Module { return nil }
