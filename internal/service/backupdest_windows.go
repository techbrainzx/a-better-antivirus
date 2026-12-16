package service

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func backupConnections(pids []uint32) ([]procinfo.Conn, error) { return procinfo.Connections(pids) }

// Never open a UNC path to identify it. Query the kernel drive mapping.
// A mapped share without an independently visible numeric server, a direct
// UNC path and redirected directories are all inconclusive.
func backupMount(_ uint32, place string) config.BackupDest {
	place = filepath.FromSlash(place)
	if len(place) < 3 || place[1] != ':' || place[2] != '\\' || filepath.Clean(place) != place {
		return config.BackupDest{}
	}
	drive, err := windows.UTF16PtrFromString(place[:2])
	if err != nil {
		return config.BackupDest{}
	}
	buf := make([]uint16, 4096)
	if _, err := windows.QueryDosDevice(drive, &buf[0], uint32(len(buf))); err != nil {
		return config.BackupDest{}
	}
	target := windows.UTF16ToString(buf)
	if strings.HasPrefix(target, `\Device\LanmanRedirector\`) {
		parts := strings.Split(strings.TrimPrefix(target, `\Device\LanmanRedirector\`), `\`)
		if len(parts) > 0 && strings.HasPrefix(parts[0], ";") {
			parts = parts[1:]
		}
		if len(parts) >= 2 && parts[1] != "" {
			return shareDestination("smb", strings.Join(parts, `\`), parts[0])
		}
	}
	if !strings.HasPrefix(target, `\Device\HarddiskVolume`) {
		return config.BackupDest{}
	}
	root, err := windows.UTF16PtrFromString(place[:3])
	if err != nil {
		return config.BackupDest{}
	}
	if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		return config.BackupDest{}
	}
	cur := place[:3]
	for _, part := range strings.Split(place[3:], `\`) {
		if strings.ContainsAny(part, ":*?") || strings.TrimRight(part, " .") != part {
			return config.BackupDest{}
		}
		cur = filepath.Join(cur, part)
		path, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return config.BackupDest{}
		}
		attr, err := windows.GetFileAttributes(path)
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			break
		}
		if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return config.BackupDest{}
		}
	}
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &buf[0], uint32(len(buf))); err != nil {
		return config.BackupDest{}
	}
	return config.BackupDest{Kind: config.DestVolume, ID: strings.ToLower(windows.UTF16ToString(buf))}
}

func systemSSH(img string) bool {
	system, err := windows.GetSystemDirectory()
	return err == nil && strings.EqualFold(img, filepath.Join(system, "OpenSSH", "ssh.exe"))
}
