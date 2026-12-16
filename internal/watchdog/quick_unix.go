//go:build darwin || linux

package watchdog

import "context"

// Quick is a cheap look (only whether their files are there) that the check and the stop check are still in place:
// the service takes it every minute, and the full look (Status, Ensure)
// when it fails.
func Quick() bool {
	ok, _ := status()
	return ok && stopCheckThere()
}

// Watch tells changed when the system's list of scheduled jobs changes
// where the checks are kept. Here the minute's Quick look does that job.
func Watch(ctx context.Context, changed func()) {}

// FullEveryMinute: macOS and Linux take the full look (Status) only when
// Quick fails, and at the 5-minute health check (see quick_windows.go).
const FullEveryMinute = false
