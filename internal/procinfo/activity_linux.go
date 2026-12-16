package procinfo

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Activity is how much CPU time each running process has used so far, and
// how many times the system has switched threads in all (both only grow;
// compare two readings). From /proc.
func Activity() (cpu map[uint32]time.Duration, switches uint64, err error) {
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "ctxt "); ok {
				switches, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			}
		}
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, 0, err
	}
	cpu = make(map[uint32]time.Duration, len(ents))
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		if t, ok := statCPU(string(b)); ok {
			cpu[uint32(pid)] = t
		}
	}
	return cpu, switches, nil
}

// statCPU is utime + stime from a /proc/<pid>/stat line (fields 14 and 15,
// counted after the name in parentheses, which may hold spaces).
func statCPU(stat string) (time.Duration, bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 13 {
		return 0, false
	}
	u, err1 := strconv.ParseUint(f[11], 10, 64)
	s, err2 := strconv.ParseUint(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return time.Duration(u+s) * time.Second / clockTicks, true
}

// clockTicks is USER_HZ, the unit of /proc's CPU times: 100 on every
// Linux there is (the kernel fixes it for user space).
const clockTicks = 100
