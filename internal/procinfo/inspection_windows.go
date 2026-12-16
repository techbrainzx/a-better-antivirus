package procinfo

// What the background check and the flight recorder ask about a
// process on Windows.

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// StartedAt says when a process started.
func StartedAt(pid uint32) (time.Time, error) {
	ct, err := CreateTime(pid)
	if err != nil {
		return time.Time{}, err
	}
	ft := windows.Filetime{HighDateTime: uint32(uint64(ct) >> 32), LowDateTime: uint32(uint64(ct))}
	return time.Unix(0, ft.Nanoseconds()), nil
}

// ParentPID is the process that started pid (0 if unknown). Windows keeps
// the number only: the parent may have exited and its number been reused.
func ParentPID(pid uint32) uint32 {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil {
		return 0
	}
	return uint32(pbi.InheritedFromUniqueProcessId)
}

const systemExtendedHandleInformation = 64

// handleEntry is SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.
type handleEntry struct {
	Object                uintptr
	UniqueProcessID       uintptr
	HandleValue           uintptr
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

var procNtQuerySystemInformation = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

// systemHandles lists every handle open on the system (keep: which to
// keep; nil keeps all).
func systemHandles(keep func(e *handleEntry) bool) ([]handleEntry, error) {
	size := uint32(1 << 20)
	for try := 0; try < 8; try++ {
		buf := make([]byte, size)
		var ret uint32
		r, _, _ := procNtQuerySystemInformation.Call(systemExtendedHandleInformation, uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&ret)))
		const statusInfoLengthMismatch = 0xC0000004
		if uint32(r) == statusInfoLengthMismatch {
			size = ret + 1<<20
			if size < uint32(len(buf))*2 {
				size = uint32(len(buf)) * 2
			}
			continue
		}
		if r != 0 {
			return nil, fmt.Errorf("NtQuerySystemInformation: %#x", r)
		}
		n := *(*uintptr)(unsafe.Pointer(&buf[0]))
		head := 2 * unsafe.Sizeof(uintptr(0))
		esz := unsafe.Sizeof(handleEntry{})
		var out []handleEntry
		for i := uintptr(0); i < n && head+(i+1)*esz <= uintptr(len(buf)); i++ {
			e := (*handleEntry)(unsafe.Pointer(&buf[head+i*esz]))
			if keep == nil || keep(e) {
				out = append(out, *e)
			}
		}
		return out, nil
	}
	return nil, errors.New("the handle list kept growing")
}

// handlesOf lists the handle values pid has open.
func handlesOf(pid uint32) ([]uintptr, error) {
	es, err := systemHandles(func(e *handleEntry) bool { return uint32(e.UniqueProcessID) == pid })
	if err != nil {
		return nil, err
	}
	out := make([]uintptr, len(es))
	for i, e := range es {
		out[i] = e.HandleValue
	}
	return out, nil
}

// OpenFiles lists the files on disk a process has open. Each name is asked
// for with a time limit: a frozen program in the middle of reading a file
// can keep the question waiting.
func OpenFiles(pid uint32) ([]string, error) {
	hs, err := handlesOf(pid)
	if err != nil {
		return nil, err
	}
	src, err := open(pid, windows.PROCESS_DUP_HANDLE)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(src)
	self := windows.CurrentProcess()
	var out []string
	for _, hv := range hs {
		var dup windows.Handle
		if windows.DuplicateHandle(src, windows.Handle(hv), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
			continue
		}
		if t, _ := windows.GetFileType(dup); t != windows.FILE_TYPE_DISK {
			windows.CloseHandle(dup)
			continue
		}
		name, ok := queryFile(dup, finalPath)
		if !ok {
			// Stuck: the handle stays with the question; give up on the rest.
			break
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

// queryFile takes ownership of the duplicate. A slow lookup may still
// be using it when the caller gives up. The worker must close it even
// then, or ABA itself can keep the file open and prevent rearming.
func queryFile[T any](h windows.Handle, read func(windows.Handle) T) (T, bool) {
	done := make(chan T, 1)
	go func() {
		// A panic in this worker cannot be caught by the command that
		// requested the evidence. Treat an unreadable handle like a timeout.
		var v T
		defer func() {
			windows.CloseHandle(h)
			if recover() != nil {
				close(done)
				return
			}
			done <- v
		}()
		v = read(h)
	}()
	select {
	case s, ok := <-done:
		return s, ok
	case <-time.After(500 * time.Millisecond):
		var zero T
		return zero, false
	}
}

func finalPath(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || int(n) >= len(buf) {
		return ""
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
}

// ReadMemory hands fn a process's private memory (where its own data
// lives, not the files it mapped), a chunk at a time, at most limit bytes
// in all; fn returns false to stop.
func ReadMemory(pid uint32, limit int64, fn func(base uint64, b []byte) bool) (int64, error) {
	h, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	const (
		chunk    = 1 << 20
		memPriv  = 0x20000
		noAccess = windows.PAGE_NOACCESS | windows.PAGE_GUARD
	)
	buf := make([]byte, chunk)
	var total int64
	var mbi windows.MemoryBasicInformation
	for addr := uintptr(0); windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi)) == nil; {
		next := mbi.BaseAddress + mbi.RegionSize
		if mbi.State == windows.MEM_COMMIT && mbi.Type == memPriv && mbi.Protect != 0 && mbi.Protect&noAccess == 0 {
			for off := uintptr(0); off < mbi.RegionSize; off += chunk {
				n := mbi.RegionSize - off
				if n > chunk {
					n = chunk
				}
				if total+int64(n) > limit {
					return total, nil
				}
				var got uintptr
				windows.ReadProcessMemory(h, mbi.BaseAddress+off, &buf[0], n, &got)
				if got == 0 {
					break
				}
				total += int64(got)
				if !fn(uint64(mbi.BaseAddress+off), buf[:got]) {
					return total, nil
				}
			}
		}
		if next <= addr {
			break
		}
		addr = next
	}
	return total, nil
}

var (
	procGetMappedFileNameW = windows.NewLazySystemDLL("psapi.dll").NewProc("GetMappedFileNameW")
	procQueryDosDeviceW    = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryDosDeviceW")
)

// CodeFiles lists the program files a process runs code from: its own
// program and every DLL it has loaded, wherever they are on disk. A
// self-unpacking program (a PyInstaller or Electron bundle) loads its
// libraries from the folder it unpacked itself into. The list comes from the
// files mapped into its memory, which works for a program of any
// architecture (an x64 program under emulation on Arm too).
func CodeFiles(pid uint32) ([]string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	const memImage = 0x1000000
	devices := dosDevices()
	seen := map[string]bool{}
	var out []string
	buf := make([]uint16, windows.MAX_LONG_PATH)
	var mbi windows.MemoryBasicInformation
	for addr := uintptr(0); windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi)) == nil; {
		next := mbi.BaseAddress + mbi.RegionSize
		if mbi.Type == memImage && mbi.BaseAddress == mbi.AllocationBase {
			n, _, _ := procGetMappedFileNameW.Call(uintptr(h), mbi.BaseAddress, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if n > 0 && int(n) < len(buf) {
				if p := dosPath(windows.UTF16ToString(buf[:n]), devices); p != "" && !seen[strings.ToLower(p)] {
					seen[strings.ToLower(p)] = true
					out = append(out, p)
				}
			}
		}
		if next <= addr {
			break
		}
		addr = next
	}
	return out, nil
}

// dosDevices maps the kernel's names of the drives (\Device\HarddiskVolume3)
// to their letters (C:).
func dosDevices() map[string]string {
	m := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		d, _ := windows.UTF16PtrFromString(drive)
		n, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 {
			m[strings.ToLower(windows.UTF16ToString(buf[:n]))] = drive
		}
	}
	return m
}

// dosPath turns \Device\HarddiskVolume3\Users\x into C:\Users\x ("" if the
// drive isn't known).
func dosPath(p string, devices map[string]string) string {
	l := strings.ToLower(p)
	for dev, drive := range devices {
		if strings.HasPrefix(l, dev+`\`) {
			return drive + p[len(dev):]
		}
	}
	return ""
}

// FileHandle is one handle a program has open to a file (on a drive, or on
// a share: then its name is \\host\share\…), as CloseFiles saw it.
type FileHandle struct {
	Value  uintptr
	Access uint32 // what the program opened it for
	Name   string // the file's path as Windows says it now ("" if it couldn't)
	ID     string // the file's identity ("" if it couldn't be read)
	How    string // how the identity was read, or why it couldn't be
	Took   string // what was done with it ("" nothing: not the file wanted)
}

func (f FileHandle) String() string {
	s := fmt.Sprintf("handle %#x access %#x name %q id %q (%s)", f.Value, f.Access, f.Name, f.ID, f.How)
	if f.Took != "" {
		s += ": " + f.Took
	}
	return s
}

// Taken is what CloseFiles did in a program.
type Taken struct {
	Closed, StandIns int
	Files            []FileHandle // every file handle looked at
	Others           int          // handles that aren't files
}

// CloseFiles closes, inside process pid (frozen: nothing of it runs while
// this is done), each of its handles to a file that is (matches, asked of
// what a copy of the handle says) the one wanted, and puts a handle to the
// NUL device in its place: the same handle number, so the program never
// uses a number Windows has since handed out for something else; reading
// it gives nothing, writing it goes nowhere. When the stand-in doesn't land
// on that number it isn't left either (StandIns counts those that did).
// Nothing else of the program is touched. Each question is asked with a
// time limit (see queryFile); a stuck one ends the look.
func CloseFiles(pid uint32, matches func(FileHandle) bool) (Taken, error) {
	var tk Taken
	nulName, _ := windows.UTF16PtrFromString("NUL")
	nul, nerr := windows.CreateFile(nulName, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if nerr == nil {
		defer windows.CloseHandle(nul)
	}
	es, err := systemHandles(func(e *handleEntry) bool { return uint32(e.UniqueProcessID) == pid })
	if err != nil {
		return tk, err
	}
	src, err := open(pid, windows.PROCESS_DUP_HANDLE)
	if err != nil {
		return tk, err
	}
	defer windows.CloseHandle(src)
	self := windows.CurrentProcess()
	for _, e := range es {
		hv := e.HandleValue
		var dup windows.Handle
		if windows.DuplicateHandle(src, windows.Handle(hv), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
			tk.Others++
			continue
		}
		if t, _ := windows.GetFileType(dup); t != windows.FILE_TYPE_DISK {
			windows.CloseHandle(dup)
			tk.Others++
			continue
		}
		f, ok := queryFile(dup, func(dup windows.Handle) FileHandle {
			f := FileHandle{Value: hv, Access: e.GrantedAccess, Name: handleName(dup)}
			f.ID, f.How = safefile.HandleIDHow(dup)
			return f
		})
		if !ok {
			// (the copy stays with the question)
			tk.Files = append(tk.Files, FileHandle{Value: hv, Access: e.GrantedAccess, How: "stuck: couldn't be told in time"})
			return tk, errors.New("a handle's file couldn't be told in time")
		}
		if matches(f) {
			f.Took = takeOne(src, self, nul, nerr, hv, &tk)
		}
		tk.Files = append(tk.Files, f)
	}
	return tk, nil
}

// takeOne closes handle hv in the program (src) and puts NUL in its place;
// it says what happened.
func takeOne(src, self, nul windows.Handle, nerr error, hv uintptr, tk *Taken) string {
	if err := windows.DuplicateHandle(src, windows.Handle(hv), 0, nil, 0, false, windows.DUPLICATE_CLOSE_SOURCE); err != nil {
		return "couldn't be closed: " + err.Error()
	}
	tk.Closed++
	if nerr != nil {
		return "closed (no NUL to put in its place: " + nerr.Error() + ")"
	}
	var got windows.Handle
	if err := windows.DuplicateHandle(self, nul, src, &got, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return "closed (NUL couldn't be put in its place: " + err.Error() + ")"
	}
	if uintptr(got) == hv {
		tk.StandIns++
		return "closed, NUL in its place"
	}
	windows.DuplicateHandle(src, got, 0, nil, 0, false, windows.DUPLICATE_CLOSE_SOURCE)
	return fmt.Sprintf("closed (NUL landed on %#x, so it was taken out again: nothing in its place)", uintptr(got))
}

// handleName is the path of the file open as h, the way a person writes it
// (C:\…, or \\host\share\… for a share), or Windows' own name for it
// (\Device\…) when it has no such path. "" if neither could be had.
func handleName(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	for _, flags := range []uint32{0, 2 /* VOLUME_NAME_NT */} {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), flags)
		if err != nil || int(n) > len(buf) {
			continue
		}
		s := windows.UTF16ToString(buf[:n])
		if strings.HasPrefix(s, `\\?\UNC\`) {
			return `\\` + s[len(`\\?\UNC\`):]
		}
		return strings.TrimPrefix(s, `\\?\`)
	}
	return ""
}
