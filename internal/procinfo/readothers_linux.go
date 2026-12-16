package procinfo

import (
	"os"
	"strconv"
	"strings"
)

// capSysPtrace is the power to look into other programs (CAP_SYS_PTRACE):
// reading another user's program's environment, or a program's that keeps
// itself from being looked into, needs it, root or not.
const capSysPtrace = 19

// CanReadOthers says whether ABA has the power to read every program's
// environment here (root with its usual powers does; root in a container
// or under a locked-down service file may not).
func CanReadOthers() bool {
	b, err := os.ReadFile("/proc/self/status")
	return err == nil && capEffHas(string(b), capSysPtrace)
}

// capEffHas: the effective powers in a /proc/<pid>/status include bit.
func capEffHas(status string, bit uint) bool {
	for _, l := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && n&(1<<bit) != 0
		}
	}
	return false
}
