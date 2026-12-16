package service

import (
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lastChange: the latest of a file's last-write and creation times (a copy
// put in place keeps its old write time but is created now).
func lastChange(_ string, fi os.FileInfo) time.Time {
	at := fi.ModTime()
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		if c := time.Unix(0, d.CreationTime.Nanoseconds()); c.After(at) {
			at = c
		}
	}
	return at
}

// startupSpools: none beyond the scheduled tasks (tasksWritten).
func startupSpools() []string { return nil }

// startupFiles are the PowerShell profiles (round 7): the computer's
// (System32\WindowsPowerShell\v1.0, PowerShell 7's own folder) and each
// person's (Documents\WindowsPowerShell and Documents\PowerShell), which
// every PowerShell that starts runs.
func startupFiles() []string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	sys := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0")
	files := []string{filepath.Join(sys, "profile.ps1"), filepath.Join(sys, "Microsoft.PowerShell_profile.ps1")}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		files = append(files, filepath.Join(pf, "PowerShell", "7", "profile.ps1"), filepath.Join(pf, "PowerShell", "7", "Microsoft.PowerShell_profile.ps1"))
	}
	users := filepath.Join(filepath.VolumeName(root)+`\`, "Users")
	if ents, err := os.ReadDir(usersDir(users)); err == nil {
		for _, d := range ents {
			if !d.IsDir() {
				continue
			}
			for _, sub := range []string{"WindowsPowerShell", "PowerShell"} {
				for _, f := range []string{"profile.ps1", "Microsoft.PowerShell_profile.ps1"} {
					files = append(files, filepath.Join(users, d.Name(), "Documents", sub, f))
				}
			}
		}
	}
	return files
}

// usersDir: the folder of people's folders (a variable for tests).
var usersDir = func(d string) string { return d }
