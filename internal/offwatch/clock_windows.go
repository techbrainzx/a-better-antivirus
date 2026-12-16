package offwatch

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

var queryUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// ClockNow reads the system's own clocks: since Windows started with sleep
// and hibernation (GetTickCount64) and without (QueryUnbiasedInterruptTime,
// in 100 ns steps).
func ClockNow() config.Clock {
	if getTickCount64.Find() != nil {
		return config.Clock{}
	}
	ms, _, _ := getTickCount64.Call()
	c := config.Clock{Up: time.Duration(ms) * time.Millisecond}
	if queryUnbiasedInterruptTime.Find() == nil {
		var t uint64
		if r, _, _ := queryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&t))); r != 0 {
			c.Awake = time.Duration(t) * 100
		}
	}
	return c
}
