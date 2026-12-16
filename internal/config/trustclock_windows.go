package config

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var trustTick = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

func trustBoot() (string, time.Duration) {
	// SYSTEM_BOOT_ENVIRONMENT_INFORMATION starts with the boot GUID.
	var info struct {
		ID       windows.GUID
		Firmware uint32
		Flags    uint64
	}
	var size uint32
	if windows.NtQuerySystemInformation(windows.SystemBootEnvironmentInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &size) != nil ||
		size < 16 || info.ID == (windows.GUID{}) || trustTick.Find() != nil {
		return "", 0
	}
	ms, _, _ := trustTick.Call()
	return info.ID.String(), time.Duration(ms) * time.Millisecond
}
