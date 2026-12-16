package people

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// order: the session's login UID (which su and sudo keep: the person who
// signed in, even after `su admin` and sudo), the account at the start of
// the chain of processes, the account sudo or pkexec was called from.
//
// Last, the person at the screen (the main seat's active session), as
// macOS falls back to the console's owner: what the service runs for the
// app (Clean up) has none of the others.
func order() []func() string {
	return []func() string{loginUID, sessionPerson, env("SUDO_UID"), env("PKEXEC_UID"), func() string { return seatUser(seatFile) }}
}

// seatFile is logind's state of the main seat (the screen and keyboard).
const seatFile = "/run/systemd/seats/seat0"

// seatUser is the account of the seat's active session (ACTIVE_UID), or "".
func seatUser(file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "ACTIVE_UID="); ok {
			if _, err := strconv.ParseUint(v, 10, 32); err == nil {
				return v
			}
		}
	}
	return ""
}

func loginUID() string {
	b, err := os.ReadFile("/proc/self/loginuid")
	if err != nil {
		return ""
	}
	if id := strings.TrimSpace(string(b)); id != "4294967295" {
		return id
	}
	return ""
}

func folders(home, uid string) config.UserInfo {
	cfgHome, dataHome := filepath.Join(home, ".config"), filepath.Join(home, ".local", "share")
	dirs := xdgUserDirs(home, cfgHome, uid)
	return config.UserInfo{
		Profile: home, Desktop: dirs["DESKTOP"], Documents: dirs["DOCUMENTS"], Downloads: dirs["DOWNLOAD"],
		// The nearest things Linux has to AppData: where apps keep their
		// settings, and where they keep their data.
		RoamingAppData: cfgHome, LocalAppData: dataHome,
	}
}

// xdgUserDirs reads where the user's Desktop, Documents and Downloads are
// (~/.config/user-dirs.dirs), falling back to the usual names. The file is
// the user's own, so what it says is only taken when it's a place of
// theirs: inside their home folder, or a folder that belongs to them, after
// following links (see theirs). Anything else (/etc/cron.d, $HOME/../..)
// falls back to the usual name. ABA then plants and writes there with that
// user's rights only (see baits.asPerson).
func xdgUserDirs(home, cfgHome, uid string) map[string]string {
	out := map[string]string{"DESKTOP": filepath.Join(home, "Desktop"), "DOCUMENTS": filepath.Join(home, "Documents"), "DOWNLOAD": filepath.Join(home, "Downloads")}
	b, err := baits.ReadUserFile(filepath.Join(cfgHome, "user-dirs.dirs"), 64<<10)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		// XDG_DESKTOP_DIR="$HOME/Desktop"
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		k = strings.TrimSuffix(strings.TrimPrefix(k, "XDG_"), "_DIR")
		if _, known := out[k]; !ok || !known {
			continue
		}
		v = strings.Trim(v, `"`)
		switch {
		case v == "$HOME" || v == "$HOME/":
			continue // "no such folder": the home folder itself stands in
		case strings.HasPrefix(v, "$HOME/"):
			v = filepath.Join(home, v[len("$HOME/"):])
		case !filepath.IsAbs(v):
			continue
		}
		v = filepath.Clean(v)
		if theirs(home, v, uid) {
			out[k] = v
		}
	}
	return out
}

// theirs reports whether folder p is the user's: inside their home folder
// (not the home folder itself), or a folder they own, wherever links on the
// way lead (followed without opening anything).
func theirs(home, p, uid string) bool {
	if uid == "" || uid == "0" {
		return false // (root's account isn't protected: nothing of root's is "theirs")
	}
	inside := func(base, q string) bool {
		rel, err := filepath.Rel(base, q)
		return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, "../")
	}
	if !inside(home, p) {
		// Outside: only an existing folder of theirs.
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return false
		}
		var st unix.Stat_t
		return unix.Stat(real, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && strconv.FormatUint(uint64(st.Uid), 10) == uid
	}
	// Inside: the part that's there must still lead inside once links are
	// followed (or to a folder of theirs).
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return false
	}
	have, rest := p, ""
	for {
		if _, err := os.Lstat(have); err == nil {
			break
		}
		up := filepath.Dir(have)
		if up == have {
			return false
		}
		rest = filepath.Join(filepath.Base(have), rest)
		have = up
	}
	real, err := filepath.EvalSymlinks(have)
	if err != nil {
		return false
	}
	if inside(realHome, filepath.Join(real, rest)) {
		return true
	}
	var st unix.Stat_t
	return rest == "" && unix.Stat(real, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && strconv.FormatUint(uint64(st.Uid), 10) == uid
}
