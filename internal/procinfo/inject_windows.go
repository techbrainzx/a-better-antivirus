package procinfo

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	memPrivate = 0x20000
	execMask   = windows.PAGE_EXECUTE | windows.PAGE_EXECUTE_READ | windows.PAGE_EXECUTE_READWRITE | windows.PAGE_EXECUTE_WRITECOPY

	// Hooks, trampolines and thunks that other software (overlays, shell
	// extensions, security tools) puts into processes are small: a page here,
	// a 64 KB block there. An injected stealer is a whole program, typically
	// hundreds of KB in one block, so judge per allocation, not in total.
	injectedMin = 256 << 10

	// injectWalkFor and injectRegions bound the walk through its memory.
	injectRegions = 1 << 20
	// injectManyRegions: a walk that ran out of time after this many
	// pieces of memory was made to (no program needs that many: a stealer
	// can map half a million to time the walk out). Fewer: a busy PC.
	injectManyRegions = 100_000
)

var injectWalkFor = time.Second

// jitModules mark processes that legitimately generate code at run time
// (.NET, Java, script engines): their private executable memory proves nothing.
var jitModules = map[string]bool{
	"clr.dll": true, "coreclr.dll": true, "clrjit.dll": true, "mscorwks.dll": true, "mscorjit.dll": true,
	"jvm.dll": true, "mono-2.0-bdwgc.dll": true, "mono.dll": true, "libcef.dll": true, "v8.dll": true,
	"chakra.dll": true, "jscript9.dll": true, "edgehtml.dll": true, "luajit.dll": true,
}

// InjectedCode looks inside a running process for executable memory that
// isn't backed by any file on disk: the footprint of injected or "hollowed"
// code (a stealer running inside a legitimate program). It reports a short
// description when it finds some. Processes that host a JIT compiler are
// skipped (ok=false), since generating code is their normal behaviour. A
// walk that runs out of time (a busy PC) says so in detail with found
// false: that's a note, not evidence; unless it was already past
// injectManyRegions pieces.
func InjectedCode(pid uint32) (detail string, found bool) {
	h, err := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	// Hollowed out first: the program it runs isn't its file at all. That's
	// proof whatever the program is (a .NET tool hollowed out by a .NET
	// stealer hosts a JIT too) and however small what it runs (a miner's
	// watchdog is a few KB of code).
	if hollowed(h) {
		return hollowedSays + " (it was hollowed out): something else runs inside it", true
	}
	if jit := hostsJIT(h); jit != "" {
		return "", false
	}

	blocks := map[uintptr]uintptr{} // allocation base -> executable bytes
	withPE := 0
	var mbi windows.MemoryBasicInformation
	// Bounded: this runs before the alert, and a process can map memory in
	// countless pieces. One mapped in more pieces than any program needs
	// has something to hide in all that: that counts. Running out of time
	// is only said (a busy PC is slow to walk anything).
	until := time.Now().Add(injectWalkFor)
	for i, addr := 0, uintptr(0); ; i++ {
		if i >= injectRegions {
			return ManyPieces + " that ABA couldn't look through it all: code could be hiding in it", true
		}
		if i&1023 == 0 && time.Now().After(until) {
			if i >= injectManyRegions {
				return fmt.Sprintf(ManyPieces+" (over %d) that ABA couldn't look through it all in time: code could be hiding in it", i/1000*1000), true
			}
			return "ABA ran out of time looking through its memory for code that isn't from a file", false
		}
		if err := windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi)); err != nil {
			break
		}
		if mbi.State == windows.MEM_COMMIT && mbi.Type == memPrivate &&
			mbi.Protect&execMask != 0 && mbi.Protect&windows.PAGE_GUARD == 0 {
			blocks[mbi.AllocationBase] += mbi.RegionSize
			var hdr [2]byte
			var n uintptr
			if windows.ReadProcessMemory(h, mbi.BaseAddress, &hdr[0], 2, &n) == nil && n == 2 && hdr[0] == 'M' && hdr[1] == 'Z' {
				withPE++
			}
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	var biggest uintptr
	for _, size := range blocks {
		if size > biggest {
			biggest = size
		}
	}
	if withPE == 0 && biggest < injectedMin {
		return "", false
	}
	if withPE > 0 {
		return fmt.Sprintf(wholeProgramSays+" that isn't backed by any file on disk (%d KB): code was injected into it", biggest>>10), true
	}
	return fmt.Sprintf("it's running %d KB of code that isn't from any file on disk: code was injected into it", biggest>>10), true
}

// SideLoaded looks for a DLL loaded from the program's own folder (or below
// it) that signed() rejects, and returns the first one. That's DLL
// sideloading: a genuine, signed program started from a folder the attacker
// controls loads whatever DLL sits next to it, and the stealer is that DLL.
// DLLs from elsewhere (Windows, Program Files, an editor's extensions) are
// not looked at.
func SideLoaded(pid uint32, image string, signed func(path string) bool) (dll string, found bool) {
	h, err := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	mods := make([]windows.Handle, 2048)
	var need uint32
	if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need, windows.LIST_MODULES_ALL); err != nil {
		return "", false
	}
	n := int(need / uint32(unsafe.Sizeof(mods[0])))
	if n > len(mods) {
		n = len(mods)
	}
	dir := strings.ToLower(image[:strings.LastIndexAny(image, `\/`)+1])
	if len(dir) < 4 {
		return "", false
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	seen := map[string]bool{}
	for _, m := range mods[:n] {
		if windows.GetModuleFileNameEx(h, m, &buf[0], uint32(len(buf))) != nil {
			continue
		}
		p := windows.UTF16ToString(buf)
		lp := strings.ToLower(p)
		if seen[lp] || !strings.HasPrefix(lp, dir) || samePath(p, image) {
			continue
		}
		seen[lp] = true
		if !signed(p) {
			return p, true
		}
	}
	return "", false
}

// hostsJIT returns the name of a JIT module loaded in the process, if any.
func hostsJIT(h windows.Handle) string {
	mods := make([]windows.Handle, 1024)
	var need uint32
	if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need, windows.LIST_MODULES_ALL); err != nil {
		return ""
	}
	n := int(need / uint32(unsafe.Sizeof(mods[0])))
	if n > len(mods) {
		n = len(mods)
	}
	buf := make([]uint16, 260)
	for _, m := range mods[:n] {
		if windows.GetModuleBaseName(h, m, &buf[0], uint32(len(buf))) != nil {
			continue
		}
		if name := strings.ToLower(windows.UTF16ToString(buf)); jitModules[name] {
			return name
		}
	}
	return ""
}

// pebImageBase is where PEB.ImageBaseAddress is (64-bit PEB; a 32-bit
// program under WOW64 has one too, the one NtQueryInformationProcess gives).
const pebImageBase = 0x10

// hollowed reports whether the main program of the process h is private
// memory instead of a mapping of its executable: process hollowing (start a
// Windows program suspended, swap its code for another program's, let it
// run). A process Windows started normally always runs a mapped image.
func hollowed(h windows.Handle) bool {
	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil || pbi.PebBaseAddress == nil {
		return false
	}
	var base uintptr
	if err := readMem(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress))+pebImageBase, unsafe.Pointer(&base), unsafe.Sizeof(base)); err != nil || base == 0 {
		return false
	}
	var mbi windows.MemoryBasicInformation
	if err := windows.VirtualQueryEx(h, base, &mbi, unsafe.Sizeof(mbi)); err != nil {
		return false
	}
	return mbi.State == windows.MEM_COMMIT && mbi.Type == memPrivate
}

// What InjectedCode says when what it found can only be put in: the
// program it runs isn't its file, or a whole program sits in its memory.
const (
	hollowedSays     = "the program running in it isn't its file on disk"
	wholeProgramSays = "it's running a whole program from memory"
)

// CodePutIn looks inside a running app for code put into it from outside:
// only what nothing honest does (a hollowed program, a whole program in
// its memory, a library loaded from a folder of yours that nothing signs:
// see dllPutIn). Code made while it runs (a browser's or an editor's script
// engine) never counts here.
func CodePutIn(pid uint32, image string) (detail string, found bool) {
	d, ok := InjectedCode(pid)
	if ok && (strings.HasPrefix(d, hollowedSays) || strings.HasPrefix(d, wholeProgramSays)) {
		return d, true
	}
	if dll, ok := dllPutIn(loadedModules(pid), image, systemRoots(), func(p string) bool { return provenance.Verify(p).Valid }); ok {
		return "it has loaded " + dll + ", a library from outside its own folder that nothing signs", true
	}
	return "", false
}

// loadedModules are the files of the libraries process pid has loaded.
func loadedModules(pid uint32) []string {
	h, err := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	mods := make([]windows.Handle, 2048)
	var need uint32
	if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need, windows.LIST_MODULES_ALL); err != nil {
		return nil
	}
	n := min(int(need/uint32(unsafe.Sizeof(mods[0]))), len(mods))
	buf := make([]uint16, windows.MAX_LONG_PATH)
	var out []string
	for _, m := range mods[:n] {
		if windows.GetModuleFileNameEx(h, m, &buf[0], uint32(len(buf))) == nil {
			out = append(out, windows.UTF16ToString(buf))
		}
	}
	return out
}

// systemRoots are the folders only administrators can add files to:
// Windows and Program Files.
func systemRoots() []string {
	var out []string
	for _, v := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if d := os.Getenv(v); d != "" {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		out = []string{`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`}
	}
	return out
}
