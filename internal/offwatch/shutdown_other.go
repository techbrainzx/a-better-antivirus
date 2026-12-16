//go:build !darwin

package offwatch

import "time"

// lastShutdown: Windows and Linux tell the service as they go down
// (config.OffWatch.ShutdownKnown), so no record is read.
func lastShutdown(time.Time) time.Time { return time.Time{} }
