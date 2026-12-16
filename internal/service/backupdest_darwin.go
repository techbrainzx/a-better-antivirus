package service

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func backupConnections(pids []uint32) ([]procinfo.Conn, error) {
	var out []procinfo.Conn
	for _, pid := range pids {
		cs, err := procinfo.SocketsOf(pid)
		if err != nil {
			return nil, err
		}
		out = append(out, cs...)
	}
	return out, nil
}

// Match mounted filesystems without refreshing their network statistics.
// Only inspect local directories, and refuse redirects.
func backupMount(_ uint32, place string) config.BackupDest {
	if !filepath.IsAbs(place) || filepath.Clean(place) != place {
		return config.BackupDest{}
	}
	mounts := make([]unix.Statfs_t, 512)
	n, err := unix.Getfsstat(mounts, unix.MNT_NOWAIT)
	if err != nil || n >= len(mounts) {
		return config.BackupDest{}
	}
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(place, "/"), "/") {
		candidate := filepath.Join(cur, part)
		for _, m := range mounts[:n] {
			if !strings.EqualFold(unix.ByteSliceToString(m.Mntonname[:]), candidate) || m.Flags&unix.MNT_LOCAL != 0 {
				continue
			}
			fs := unix.ByteSliceToString(m.Fstypename[:])
			source := unix.ByteSliceToString(m.Mntfromname[:])
			if fs == "nfs" {
				if host, _, ok := strings.Cut(source, ":/"); ok {
					return shareDestination(fs, source, host)
				}
			}
			if fs == "smbfs" {
				host, _, ok := strings.Cut(strings.TrimPrefix(source, "//"), "/")
				if ok {
					return shareDestination(fs, source, host)
				}
			}
			return config.BackupDest{}
		}
		st, err := os.Lstat(candidate)
		if os.IsNotExist(err) {
			break
		}
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return config.BackupDest{}
		}
		cur = candidate
	}
	p, err := unix.BytePtrFromString(cur)
	if err != nil {
		return config.BackupDest{}
	}
	var stat unix.Statfs_t
	if unix.Statfs(cur, &stat) != nil || stat.Flags&unix.MNT_LOCAL == 0 {
		return config.BackupDest{}
	}
	attr := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Volattr: unix.ATTR_VOL_INFO | unix.ATTR_VOL_UUID}
	var v struct {
		Size uint32
		UUID [16]byte
	}
	_, _, errno := syscall.Syscall6(unix.SYS_GETATTRLIST, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&attr)), uintptr(unsafe.Pointer(&v)), unsafe.Sizeof(v), unix.FSOPT_NOFOLLOW, 0)
	if errno != 0 || uintptr(v.Size) != unsafe.Sizeof(v) || v.UUID == [16]byte{} {
		return config.BackupDest{}
	}
	return config.BackupDest{Kind: config.DestVolume, ID: hex.EncodeToString(v.UUID[:])}
}

func systemSSH(img string) bool { return img == "/usr/bin/ssh" }
