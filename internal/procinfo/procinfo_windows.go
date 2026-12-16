package procinfo

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

func open(pid uint32, access uint32) (windows.Handle, error) {
	return windows.OpenProcess(access, false, pid)
}

// CreateTime returns the process creation FILETIME as int64.
func CreateTime(pid uint32) (int64, error) {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return 0, err
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime), nil
}

// ImagePath returns the full path of the process executable.
func ImagePath(pid uint32) (string, error) {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	// (started by an 8.3 short name, C:\Users\bob\DOWNLO~1\x.exe, it's named so here:
	// the long name, as every folder ABA compares it with is kept)
	return paths.LongName(windows.UTF16ToString(buf[:n])), nil
}

// CommandLine returns the process command line (Windows 8.1+).
func CommandLine(pid uint32) (string, error) {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var need uint32
	buf := make([]byte, 4096)
	for i := 0; i < 3; i++ {
		err = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &need)
		if err == nil {
			break
		}
		if need > uint32(len(buf)) {
			buf = make([]byte, need)
			continue
		}
		return "", err
	}
	if err != nil {
		return "", err
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	if us.Buffer == nil || us.Length == 0 {
		return "", nil
	}
	return windows.UTF16ToString(unsafe.Slice(us.Buffer, us.Length/2)), nil
}

var (
	ntdll             = windows.NewLazySystemDLL("ntdll.dll")
	procNtSuspendProc = ntdll.NewProc("NtSuspendProcess")
	procNtResumeProc  = ntdll.NewProc("NtResumeProcess")
)

const processSuspendResume = 0x0800

func ntCall(p *windows.LazyProc, pid uint32) error {
	h, err := open(pid, processSuspendResume)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	r, _, _ := p.Call(uintptr(h))
	if r != 0 {
		return fmt.Errorf("%s: NTSTATUS 0x%08x", p.Name, uint32(r))
	}
	return nil
}

// Suspend freezes a process, never one of Windows' own (see WindowsCore).
func Suspend(pid uint32) error {
	if WindowsCore(pid) {
		return ErrCritical
	}
	if Protected(pid) {
		return ErrProtected
	}
	return ntCall(procNtSuspendProc, pid)
}

// Resume lets a frozen process run again: Freeze's hold on it (if this
// process has one) first, then the plain suspension.
func Resume(pid uint32) error {
	unfreeze(pid)
	return ntCall(procNtResumeProc, pid)
}

// freezeOne is how a catch freezes one process (SuspendTree and the like).
func freezeOne(pid uint32) error {
	err := Freeze(pid)
	if errors.Is(err, ErrPartialFreeze) {
		return nil // frozen as far as Windows lets it: RanAfterFreeze tells the rest
	}
	return err
}

// Kill terminates a process, never one of Windows' own (see WindowsCore).
func Kill(pid uint32) error {
	if WindowsCore(pid) {
		return ErrCritical
	}
	if testsKeepOff(pid) {
		return ErrProtected
	}
	h, err := open(pid, windows.PROCESS_TERMINATE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 0xF1)
}

// Alive reports whether pid exists and (if createTime != 0) is the same process.
func Alive(pid uint32, createTime int64) bool {
	ct, err := CreateTime(pid)
	if err != nil {
		return false
	}
	if createTime != 0 && ct != createTime {
		return false
	}
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// BaseName is a case-preserving file name of a Windows path.
func BaseName(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Base(strings.ReplaceAll(p, "/", `\`))
}

// Integrity levels (the RID of the token's mandatory label).
const (
	IntegrityLow    = 0x1000
	IntegrityMedium = 0x2000
	IntegrityHigh   = 0x3000
	IntegritySystem = 0x4000
)

// IntegrityLevel returns the process token's integrity RID.
func IntegrityLevel(pid uint32) (uint32, error) {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return 0, err
	}
	defer tok.Close()
	var n uint32
	windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		return 0, fmt.Errorf("no integrity level")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return 0, err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	sid := label.Label.Sid
	c := sid.SubAuthorityCount()
	if c == 0 {
		return 0, fmt.Errorf("bad integrity SID")
	}
	return sid.SubAuthority(uint32(c) - 1), nil
}

// WorkingDir is the folder a process runs in, where the system shows it
// ("" here: Windows keeps it inside the process).
func WorkingDir(pid uint32) string { return "" }

// Siblings lists the running processes that pid's parent started within
// `within` of it, when that parent has exited (see siblingsIn), with their
// images.
func Siblings(pid uint32, within time.Duration) []Ancestor {
	snap, err := Snapshot()
	if err != nil {
		return nil
	}
	var out []Ancestor
	for _, s := range siblingsIn(snap, pid, int64(within/100)) { // FILETIME: 100 ns units
		img, err := ImagePath(s)
		if err != nil {
			continue
		}
		out = append(out, Ancestor{PID: s, Image: img, CreateTime: snap[s].CreateTime})
	}
	return out
}
