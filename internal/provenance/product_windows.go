package provenance

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProductName is the product a Windows program says it belongs to, in its
// version information ("Visual Studio Code"), or "" if it has none. The
// version information is part of what an Authenticode signature covers: for
// a validly signed file it's what its publisher shipped. That tells apart
// the programs one publisher signs (Microsoft signs VS Code, and also
// PowerShell and dotnet.exe, which run whatever they're given) where the
// file's name, which anyone can change, can't.
func ProductName(path string) string {
	if path == "" {
		return ""
	}
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 || size > 4<<20 {
		return ""
	}
	buf := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])) != nil {
		return ""
	}
	var tp unsafe.Pointer
	var tn uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tp), &tn) != nil || tn < 4 || tp == nil {
		return ""
	}
	// (Each translation is a language and a code page, 16 bits each. The
	// first one is the program's own.)
	langs := unsafe.Slice((*uint16)(tp), tn/2)
	var vp unsafe.Pointer
	var vn uint32
	key := fmt.Sprintf(`\StringFileInfo\%04x%04x\ProductName`, langs[0], langs[1])
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), key, unsafe.Pointer(&vp), &vn) != nil || vn == 0 || vp == nil {
		return ""
	}
	name := windows.UTF16ToString(unsafe.Slice((*uint16)(vp), vn))
	runtime.KeepAlive(buf) // (vp points into it)
	return name
}
