package service

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/etw"
	"github.com/vulnix0x4/a-better-antivirus/internal/fastread"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// realFeed is the watch that tells the real-data guard of reads here.
const realFeed = "the Security log"

// fastSessionName is the fast watch's own trace session (logman query -ets).
const fastSessionName = "ABA Real Data Watch"

// kernelFile is Microsoft-Windows-Kernel-File.
var kernelFile = windows.GUID{Data1: 0xEDD08927, Data2: 0x9CC4, Data3: 0x4E65, Data4: [8]byte{0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}}

// fastStart starts the fast watch's session: Kernel-File's Create event
// alone (its keyword and its ID, both filtered by Windows before anything
// is written), handed over every 100 ms (as the network record's: a start
// heard ~0.2 s after it, measured), in buffers of its own.
var fastStart fastStarter = func(on func(fastEvent), lost func(), ended func(error)) (fastSession, error) {
	sess, err := etw.StartWith(fastSessionName, []etw.Provider{{GUID: kernelFile, Level: 5, Keywords: fastread.CreateKW,
		EventIDs: []uint16{fastread.CreateEvent}}}, etw.Options{FlushMillis: 100, BufferKB: 64, MinBuffers: 8, MaxBuffers: 128})
	if err != nil {
		return nil, &fastStartError{plain: fastPlain(err), err: err}
	}
	sess.OnEvent = func(e *etw.EventRecord) {
		ptr := 8
		if e.Header.Flags&eventHeader32Bit != 0 {
			ptr = 4
		}
		on(fastEvent{at: e.Time(), pid: e.Header.ProcessID, version: e.Header.Version, ptr: ptr, data: e.Data()})
	}
	sess.OnLost = func(time.Time, string) { lost() }
	go func() {
		err := sess.Read()
		if err == nil {
			err = errStoppedByWindows
		}
		ended(err)
	}()
	return sess, nil
}

// fastPlain is why the session couldn't start, in plain words.
func fastPlain(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return fastPlainPolicy
	case errors.Is(err, windows.ERROR_NO_SYSTEM_RESOURCES):
		return fastPlainFull
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return fastPlainHeld
	}
	return fastPlainRefused
}

// eventHeader32Bit: EVENT_HEADER_FLAG_32_BIT_HEADER (pointers in the event
// are 4 bytes).
const eventHeader32Bit = 0x0020

var errStoppedByWindows = windowsStopped{}

type windowsStopped struct{}

func (windowsStopped) Error() string { return "the session ended" }

// fastNT is a folder in the kernel's form (C: -> \Device\HarddiskVolume3).
var fastNT = procinfo.NTPath

// fastDOS is the other way, with short (8.3) names made long: a program
// may open C:\Users\bob\AppData\Local\Google\Chrome\USERDA~1\Default\LOGIND~1,
// and once a file was opened by its short name, event tracing names later
// opens of it by that name too (the test, 2026-12-10). paths.LongName also
// knows a file gone by now.
var fastDOS = func(nt string) string { return paths.LongName(procinfo.DrivePath(nt)) }

// fastSpellings is every way of naming a watched folder with short names in
// any of its parts (paths.Spellings), each watched: the match runs on every
// file open on the PC, with no time to ask the disk.
var fastSpellings = paths.Spellings

func pathForm(p string, form func(*uint16, *uint16, uint32) (uint32, error)) string {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 512)
	for range 2 {
		n, err := form(in, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return ""
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n+1)
	}
	return ""
}

// recAudited reports whether the Security log audits the folder of path
// (not when it was found too busy): its reads reach the flight recorder that
// way, and the fast watch needn't note them there too.
func (s *server) recAudited(path string) bool {
	dir := strings.ToLower(filepath.Dir(path))
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.recDirs[dir]
	return ok
}
