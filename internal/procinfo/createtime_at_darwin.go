package procinfo

import "time"

// createTimeAt: microseconds since 1970.
func createTimeAt(ct int64) time.Time { return time.UnixMicro(ct) }
