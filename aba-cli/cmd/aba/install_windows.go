package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func installedPath() (string, error) {
	// Use the machine's native Program Files location. The caller controls
	// environment variables such as ProgramFiles and ProgramW6432.
	var key syscall.Handle
	subkey, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Windows\CurrentVersion`)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, subkey, 0,
		syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &key); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(key)
	name, _ := syscall.UTF16PtrFromString("ProgramFilesDir")
	var buf [65536]byte
	var kind uint32
	n := uint32(len(buf))
	if err := syscall.RegQueryValueEx(key, name, nil, &kind, &buf[0], &n); err != nil {
		return "", err
	}
	if kind != syscall.REG_SZ || n%2 != 0 {
		return "", errors.New("invalid ProgramFilesDir value")
	}
	chars := make([]uint16, n/2)
	for i := range chars {
		chars[i] = binary.LittleEndian.Uint16(buf[2*i:])
	}
	dir := syscall.UTF16ToString(chars)
	if len(filepath.VolumeName(dir)) != 2 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", errors.New("expected a local Program Files directory")
	}
	return filepath.Join(dir, "File Access Monitor", "aba.exe"), nil
}

func trusted(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func start(path string, args []string) (int, error) {
	proc, err := os.StartProcess(path, append([]string{path}, args...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	})
	if err != nil {
		return 0, err
	}
	state, err := proc.Wait()
	if err != nil {
		return 0, err
	}
	return state.ExitCode(), nil
}
