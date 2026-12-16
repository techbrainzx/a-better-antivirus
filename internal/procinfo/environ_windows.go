package procinfo

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Where a process's environment is kept in its RTL_USER_PROCESS_PARAMETERS
// (x64 / arm64 layout): a pointer to the block, and its size in bytes.
const (
	uppEnvironment     = 0x80
	uppEnvironmentSize = 0x3F0
	maxEnvironment     = 1 << 20
)

// Environ returns the environment a process has (NAME=value), or nil if it
// can't be read. (It's the process's own memory: it may have changed it
// since it started, as it may its command line.)
func Environ(pid uint32) []string {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	var pbi windows.PROCESS_BASIC_INFORMATION
	var n uint32
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), &n) != nil {
		return nil
	}
	var params uintptr
	if readMem(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress))+pebProcessParameters, unsafe.Pointer(&params), unsafe.Sizeof(params)) != nil || params == 0 {
		return nil
	}
	var block, size uintptr
	if readMem(h, params+uppEnvironment, unsafe.Pointer(&block), unsafe.Sizeof(block)) != nil ||
		readMem(h, params+uppEnvironmentSize, unsafe.Pointer(&size), unsafe.Sizeof(size)) != nil {
		return nil
	}
	if block == 0 || size < 4 || size > maxEnvironment {
		return nil
	}
	buf := make([]uint16, size/2)
	if readMem(h, block, unsafe.Pointer(&buf[0]), uintptr(len(buf))*2) != nil {
		return nil
	}
	return splitEnvBlock(buf)
}

// splitEnvBlock splits an environment block (NAME=value strings, each ended
// by a zero, the block by an empty one). Windows' own entries for the
// current folder of each drive (=C:=C:\…) are left out.
func splitEnvBlock(buf []uint16) []string {
	var env []string
	for start := 0; start < len(buf); {
		end := start
		for end < len(buf) && buf[end] != 0 {
			end++
		}
		if end == start {
			break
		}
		if kv := windows.UTF16ToString(buf[start:end]); !strings.HasPrefix(kv, "=") && strings.Contains(kv, "=") {
			env = append(env, kv)
		}
		start = end + 1
	}
	return env
}
