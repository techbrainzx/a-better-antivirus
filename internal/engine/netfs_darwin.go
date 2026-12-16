package engine

import "golang.org/x/sys/unix"

// onNetwork reports whether p (or the nearest folder above it that exists)
// is on another computer: a file share mounted as a folder (smbfs, afpfs,
// nfs, webdav). Copying there sends the files over the network, though the
// system does the sending, not the command (see typedtwice.go's copies).
// Unsure (nothing on the way exists) is "yes".
func onNetwork(p string) bool {
	for d := p; ; {
		var st unix.Statfs_t
		if err := unix.Statfs(d, &st); err == nil {
			return st.Flags&unix.MNT_LOCAL == 0
		}
		up := parentDir(d)
		if up == d {
			return true
		}
		d = up
	}
}
