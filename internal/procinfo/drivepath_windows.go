package procinfo

import (
	"strings"
	"sync"
	"time"
)

// The drives' kernel names, kept between calls to DrivePath (it's called
// for every process that starts): looked up again when a name isn't known,
// at most every few seconds (a drive plugged in since).
var (
	drivesMu   sync.Mutex
	drives     map[string]string
	drivesRead time.Time
)

// DrivePath turns the kernel's name for a file (\Device\HarddiskVolume3\
// Users\x.exe, as Windows' event tracing gives a program) into the one
// everything else uses (C:\Users\x.exe); one on a network share
// (\Device\Mup\server\share\x.exe) into \\server\share\x.exe. "" if the
// device isn't one of this PC's drive letters.
func DrivePath(nt string) string {
	low := strings.ToLower(nt)
	if strings.HasPrefix(low, `\device\mup\`) {
		return `\\` + nt[len(`\device\mup\`):]
	}
	if !strings.HasPrefix(low, `\device\`) {
		return ""
	}
	drivesMu.Lock()
	defer drivesMu.Unlock()
	for try := 0; try < 2; try++ {
		if p := dosPath(nt, drives); p != "" {
			return p
		}
		if try == 0 && (drives == nil || time.Since(drivesRead) > 5*time.Second) {
			drives, drivesRead = dosDevices(), time.Now()
			continue
		}
		break
	}
	return ""
}

// NTPath is DrivePath the other way: C:\Users\x into
// \device\harddiskvolume3\Users\x (the device in lower case; "" if the
// drive isn't one of this PC's, or p isn't on a drive letter).
func NTPath(p string) string {
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
		return ""
	}
	drivesMu.Lock()
	defer drivesMu.Unlock()
	if drives == nil || time.Since(drivesRead) > 5*time.Second {
		drives, drivesRead = dosDevices(), time.Now()
	}
	for dev, drive := range drives {
		if strings.EqualFold(drive, p[:2]) {
			return dev + p[2:]
		}
	}
	return ""
}
