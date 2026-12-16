package session

// The desktop app on macOS: opened by the service (root) on a catch for the
// person at the screen (the owner of /dev/console), in their login session
// (launchctl asuser) and as them (sudo -u), never with the service's
// rights. Its input (the app's ticket) goes in on a pipe.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// AppPeople is the person at the screen, if anyone is signed in there.
func AppPeople() ([]AppPerson, error) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil, nil // the login window
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10))
	if err != nil {
		return nil, err
	}
	// The screen is the console session's, which launchctl asuser picks
	// from the console's owner: nothing of the person's says which.
	return []AppPerson{{UID: st.Uid, Name: u.Username, Home: u.HomeDir, Admin: isAdmin(u.Username), Verified: true}}, nil
}

// isAdmin: a member of the admin group (the people macOS lets type an
// administrator's password), as Directory Services knows it.
func isAdmin(name string) bool {
	if name == "" || name[0] == '-' {
		return false
	}
	return exec.Command("/usr/sbin/dseditgroup", "-o", "checkmember", "-m", name, "admin").Run() == nil
}

// LaunchAppFor starts exe with args as p, in their login session, with
// input on its standard input.
func LaunchAppFor(p AppPerson, exe string, input []byte, args ...string) (*AppLaunch, error) {
	if !filepath.IsAbs(exe) {
		return nil, errors.New("app path must be absolute")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("only the service (root) launches into someone's session")
	}
	uid := strconv.FormatUint(uint64(p.UID), 10)
	cmd := exec.Command("/bin/launchctl", append([]string{"asuser", uid, "/usr/bin/sudo", "-u", "#" + uid, "-H", "--", exe}, args...)...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return newLaunch(p.UID, cmd, nil), nil
}

// AppRunning reports whether the person with uid has a copy of the program
// exe running with a window (not its icon, a notification or a password
// prompt: windowless).
func AppRunning(uid uint32, exe string) bool {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", int(uid))
	if err != nil {
		return false
	}
	want := filepath.Base(exe)
	if len(want) > 16 {
		want = want[:16]
	}
	for _, p := range procs {
		if unix.ByteSliceToString(p.Proc.P_comm[:]) != want {
			continue
		}
		b, err := unix.SysctlRaw("kern.procargs2", int(p.Proc.P_pid))
		if err != nil || len(b) < 5 {
			continue
		}
		if path, args := procArgs(b); path == exe && !windowless(args) {
			return true
		}
	}
	return false
}

// procArgs reads kern.procargs2: argc, the program's path, padding, then
// argv. It returns the path and the arguments after argv[0].
func procArgs(b []byte) (string, []string) {
	if len(b) < 5 {
		return "", nil
	}
	argc := int(binary.LittleEndian.Uint32(b[:4]))
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return "", nil
	}
	path := string(rest[:i])
	rest = bytes.TrimLeft(rest[i:], "\x00")
	var argv []string
	for len(argv) < argc && len(rest) > 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			j = len(rest)
		}
		argv = append(argv, string(rest[:j]))
		if j == len(rest) {
			break
		}
		rest = rest[j+1:]
	}
	if len(argv) > 0 {
		argv = argv[1:]
	}
	return path, argv
}
