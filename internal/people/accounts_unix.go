//go:build !windows

package people

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Only an existing local home owned by this exact UID. A directory entry,
// stale account or redirected home alone isn't sufficient evidence.
func localProfile(id, name, root string) (Profile, bool) {
	uid, err := strconv.ParseUint(id, 10, 32)
	if err != nil || uid == 0 || uid == 65534 || !humanName(name) {
		return Profile{}, false
	}
	info, err := lookupUser(id)
	if err != nil || info.Uid != id || info.Username != name || !strings.HasPrefix(filepath.Clean(info.HomeDir), root+"/") {
		return Profile{}, false
	}
	fi, err := os.Lstat(info.HomeDir)
	if err != nil || !fi.IsDir() {
		return Profile{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Uid) != uid {
		return Profile{}, false
	}
	resolved, err := filepath.EvalSymlinks(info.HomeDir)
	if err != nil || resolved != filepath.Clean(info.HomeDir) {
		return Profile{}, false
	}
	u, err := infoFor(info)
	return Profile{User: u}, err == nil
}
