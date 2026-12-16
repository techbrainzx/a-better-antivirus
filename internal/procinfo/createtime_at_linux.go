package procinfo

import "time"

// createTimeAt: clock ticks since this boot under a boot marker (see
// createTime). A time from another boot can't be told: zero.
func createTimeAt(ct int64) time.Time {
	const mask = 1<<42 - 1
	if ct&^mask != createTime(0) {
		return time.Time{}
	}
	return StartFromTicks(uint64(ct & mask))
}

// SinceBoot is how long after this boot the process with create time ct
// started (to the clock tick): the scale ABA's Linux record of process
// starts keeps its times on. false for a time from another boot.
func SinceBoot(ct int64) (time.Duration, bool) {
	const mask = 1<<42 - 1
	if ct <= 0 || ct&^mask != createTime(0) {
		return 0, false
	}
	return time.Duration(ct&mask) * time.Second / userHZ, true
}

// CreateTimeSinceBoot is SinceBoot the other way: the create time of a
// process that started d after this boot (0 for none).
func CreateTimeSinceBoot(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return createTime(uint64(d * userHZ / time.Second))
}
