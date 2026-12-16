package service

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func backupConnections(pids []uint32) ([]procinfo.Conn, error) { return procinfo.Connections(pids) }

// Linux openat2 RESOLVE_CACHED. Older kernels reject this flag, leaving the
// destination unknown without making a blocking second attempt.
const resolveCached = 0x20

// Resolve only from the kernel's cache, in the backup's mount namespace.
// Do not wake a mount, follow a link or open a destination file for data.
func backupMount(pid uint32, place string) config.BackupDest {
	if !filepath.IsAbs(place) || filepath.Clean(place) != place {
		return config.BackupDest{}
	}
	root, err := unix.Open(fmt.Sprintf("/proc/%d/root", pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return config.BackupDest{}
	}
	defer unix.Close(root)
	for {
		fd, err := unix.Openat2(root, place, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: resolveCached | unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS})
		if err == unix.ENOENT && place != "/" {
			place = filepath.Dir(place)
			continue
		}
		if err != nil {
			return config.BackupDest{}
		}
		defer unix.Close(fd)
		var st unix.Statx_t
		if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &st) != nil || st.Mask&unix.STATX_MNT_ID == 0 {
			return config.BackupDest{}
		}
		f, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", pid))
		if err != nil {
			return config.BackupDest{}
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if !strings.HasPrefix(sc.Text(), strconv.FormatUint(st.Mnt_id, 10)+" ") {
				continue
			}
			return linuxBackupMount(sc.Text(), fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor), func(source string) string {
				if st.Dev_major != 0 {
					return diskUUID(st.Dev_major, st.Dev_minor)
				}
				return sourceUUID(source) // btrfs: an anonymous device number, so its disk by name
			})
		}
		return config.BackupDest{}
	}
}

func diskUUID(major, minor uint32) string {
	const dir = "/dev/disk/by-uuid"
	list, err := os.ReadDir(dir)
	if err != nil || major == 0 {
		return ""
	}
	for _, e := range list {
		var st unix.Stat_t
		if unix.Stat(filepath.Join(dir, e.Name()), &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFBLK &&
			unix.Major(st.Rdev) == major && unix.Minor(st.Rdev) == minor {
			return e.Name()
		}
	}
	return ""
}

// sourceUUID is the UUID of the block device a mount names as its source.
func sourceUUID(source string) string {
	if !strings.HasPrefix(source, "/dev/") {
		return ""
	}
	var st unix.Stat_t
	if unix.Stat(source, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return ""
	}
	return diskUUID(unix.Major(st.Rdev), unix.Minor(st.Rdev))
}

// btrfsSubvol is the subvolume a btrfs mount's options name.
func btrfsSubvol(options string) string {
	for _, option := range strings.Split(options, ",") {
		if v, ok := strings.CutPrefix(option, "subvol="); ok {
			return v
		}
	}
	return ""
}

func linuxBackupMount(line, dev string, uuid func(source string) string) config.BackupDest {
	before, after, ok := strings.Cut(line, " - ")
	m, f := strings.Fields(before), strings.Fields(after)
	// btrfs gives each subvolume a device number of its own, not the one in
	// the mount table: there the mount ID alone picked this line.
	if !ok || len(m) < 6 || len(f) < 3 || m[2] != dev && f[0] != "btrfs" {
		return config.BackupDest{}
	}
	switch f[0] {
	case "nfs", "nfs4", "cifs", "smb3":
		for _, option := range strings.Split(f[2], ",") {
			if addr, ok := strings.CutPrefix(option, "addr="); ok {
				return shareDestination(f[0], f[1]+"|"+m[3], addr)
			}
		}
	case "ext2", "ext3", "ext4", "xfs", "vfat", "exfat", "ntfs", "ntfs3", "btrfs":
		// The whole file system, or a btrfs subvolume mounted as itself
		// (Fedora's /home): named by the disk and that subvolume. A folder
		// bind-mounted from somewhere else isn't a disk of its own.
		root := m[3]
		if root != "/" && (f[0] != "btrfs" || btrfsSubvol(f[2]) != root) {
			return config.BackupDest{}
		}
		if id := uuid(f[1]); id != "" {
			if root != "/" {
				id += "|" + root
			}
			return config.BackupDest{Kind: config.DestVolume, ID: id}
		}
	}
	return config.BackupDest{}
}

func systemSSH(img string) bool { return img == "/usr/bin/ssh" }
