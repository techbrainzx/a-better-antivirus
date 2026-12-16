package procinfo

import (
	"bytes"
	"os"
	"strconv"
	"time"
)

// SystemBusy is the time every processor together has spent on anything but
// idling (and waiting for disks) since the computer started (compare two
// readings): /proc/stat's first line, one small read. False when it can't
// be read.
func SystemBusy() (time.Duration, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, false
	}
	return parseProcStatBusy(b)
}

// parseProcStatBusy: "cpu  user nice system idle iowait irq softirq steal
// ..." in clock ticks (USER_HZ, 100 a second on every Linux ABA runs on).
func parseProcStatBusy(b []byte) (time.Duration, bool) {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := bytes.Fields(line)
	if len(f) < 8 || string(f[0]) != "cpu" {
		return 0, false
	}
	var ticks int64
	for i, v := range f[1:] {
		if i == 3 || i == 4 || i >= 8 { // idle, iowait; guest time is in user already
			continue
		}
		n, err := strconv.ParseInt(string(v), 10, 64)
		if err != nil {
			return 0, false
		}
		ticks += n
	}
	return time.Duration(ticks) * 10 * time.Millisecond, true
}
