package offwatch

import (
	"time"

	"golang.org/x/sys/windows"
)

var getTickCount64 = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

// BootTime is when Windows started: the clock less the time since (which
// counts sleep, so it doesn't move while the computer sleeps; zero if it
// can't be read).
func BootTime() time.Time {
	if getTickCount64.Find() != nil {
		return time.Time{}
	}
	ms, _, _ := getTickCount64.Call()
	return time.Now().Add(-time.Duration(ms) * time.Millisecond).Truncate(time.Second)
}
