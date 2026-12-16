package origin

import (
	"time"

	"golang.org/x/sys/unix"
)

// Of reads the download address Chromium-based browsers, curl --xattr and
// wget --xattr store on a file (where the file system keeps user attributes).
func Of(path string) *Origin {
	o := &Origin{File: path, URL: xattr(path, "user.xdg.origin.url"), Referrer: xattr(path, "user.xdg.referrer.url")}
	if !useful(o.URL) && !useful(o.Referrer) {
		return nil
	}
	// (curl --xattr says it was curl; a name, never a sentence)
	if c := xattr(path, "user.creator"); c != "" && len(c) <= 32 {
		o.Via = c
	}
	return o
}

func xattr(path, name string) string {
	b := make([]byte, 4<<10)
	n, err := unix.Getxattr(path, name, b)
	if err != nil || n <= 0 {
		return ""
	}
	return clean(string(b[:n]))
}

// Born is when the file was made on this computer (its birth time, where
// the file system keeps one; zero: not known).
func Born(path string) time.Time {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME, &st); err != nil || st.Mask&unix.STATX_BTIME == 0 || st.Btime.Sec <= 0 {
		return time.Time{}
	}
	return time.Unix(st.Btime.Sec, int64(st.Btime.Nsec))
}
