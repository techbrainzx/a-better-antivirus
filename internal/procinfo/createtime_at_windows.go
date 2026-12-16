package procinfo

import "time"

// createTimeAt: a FILETIME (100 ns since 1601).
func createTimeAt(ct int64) time.Time {
	const epochDiff = 116444736000000000 // 1601 -> 1970, in 100 ns
	if ct < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, (ct-epochDiff)*100)
}
