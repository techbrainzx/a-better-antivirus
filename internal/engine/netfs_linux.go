package engine

import "golang.org/x/sys/unix"

// netFS are file systems whose files are on another computer (or come from
// a program, FUSE: sshfs, rclone): NFS, SMB/CIFS, AFS, Ceph, 9P, Coda.
var netFS = map[int64]bool{0x6969: true, 0x517B: true, 0xFF534D42: true, 0xFE534D42: true, 0x5346414F: true,
	0x00C36400: true, 0x01021997: true, 0x73757245: true, 0x65735546: true}

// onNetwork reports whether p (or the nearest folder above it that exists)
// is on another computer: a file share mounted as a folder. Copying there
// sends the files over the network, though the system does the sending,
// not the command (see typedtwice.go's copies). Unsure (nothing on the way
// exists) is "yes".
func onNetwork(p string) bool {
	for d := p; ; {
		var st unix.Statfs_t
		if err := unix.Statfs(d, &st); err == nil {
			return netFS[int64(st.Type)]
		}
		up := parentDir(d)
		if up == d {
			return true
		}
		d = up
	}
}
