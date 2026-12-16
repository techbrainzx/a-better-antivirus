package procinfo

import "time"

// SystemBusy: macOS has no cheap system-wide reading without the C library
// (host_statistics); the stall line goes by its clocks and the outside
// watch there.
func SystemBusy() (time.Duration, bool) { return 0, false }
