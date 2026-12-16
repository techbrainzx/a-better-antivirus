package procinfo

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

var linuxStates = map[byte]string{'R': "running", 'S': "sleeping", 'D': "waiting (uninterruptible)", 'T': "stopped", 't': "stopped (traced)", 'Z': "zombie", 'X': "dead", 'I': "idle"}

// Threads lists pid's threads from /proc. With detail, also where each one
// waits (wchan) and its system call.
func Threads(pid uint32, detail bool) ([]ThreadInfo, error) {
	dir := fmt.Sprintf("/proc/%d/task", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []ThreadInfo
	for _, e := range ents {
		tid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(dir + "/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		st := string(b)
		ti := ThreadInfo{ID: tid, Suspended: -1}
		if i, j := strings.IndexByte(st, '('), strings.LastIndexByte(st, ')'); i >= 0 && j > i {
			ti.Name = st[i+1 : j]
			f := strings.Fields(st[j+1:])
			if len(f) > 12 {
				ti.State = f[0]
				if s, ok := linuxStates[f[0][0]]; ok {
					ti.State = s
				}
				u, _ := strconv.ParseUint(f[11], 10, 64)
				s, _ := strconv.ParseUint(f[12], 10, 64)
				ti.CPU = time.Duration(u+s) * time.Second / clockTicks
				ti.Kernel = time.Duration(s) * time.Second / clockTicks
			}
		}
		if detail {
			if w, err := os.ReadFile(dir + "/" + e.Name() + "/wchan"); err == nil && len(w) > 0 && string(w) != "0" {
				ti.Wait = strings.TrimSpace(string(w))
			}
			if s, err := os.ReadFile(dir + "/" + e.Name() + "/syscall"); err == nil {
				ti.Syscall = strings.TrimSpace(string(s))
			}
		}
		out = append(out, ti)
	}
	return out, nil
}

// ModuleMap: Linux's stall watch goes by /proc's syscall lines instead.
func ModuleMap(pid uint32) []Module { return nil }
