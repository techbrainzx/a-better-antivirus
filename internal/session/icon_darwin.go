package session

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// LoginWindow reports whether the person with uid has a login session at
// the screen (their loginwindow runs: it's theirs while they're logged in,
// switched away to or not), and since when.
func LoginWindow(uid uint32) (time.Time, bool) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", int(uid))
	if err != nil {
		return time.Time{}, false
	}
	var first time.Time
	found := false
	for _, p := range procs {
		if unix.ByteSliceToString(p.Proc.P_comm[:]) != "loginwindow" || p.Eproc.Ucred.Uid != uid {
			continue
		}
		tv := p.Proc.P_starttime
		at := time.Unix(int64(tv.Sec), int64(tv.Usec)*1000)
		if !found || at.Before(first) {
			first = at
		}
		found = true
	}
	return first, found
}

// DesktopLogins are the people logged in at this Mac's screen and when each
// logged in: whoever owns the console now, and everyone with a loginwindow
// of their own (fast user switching keeps theirs running).
func DesktopLogins() (map[uint32]time.Time, error) {
	out := map[uint32]time.Time{}
	if fi, err := os.Stat("/dev/console"); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			at, _ := LoginWindow(st.Uid)
			out[st.Uid] = at
		}
	}
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return out, nil
	}
	for _, p := range procs {
		uid := p.Eproc.Ucred.Uid
		if uid == 0 || unix.ByteSliceToString(p.Proc.P_comm[:]) != "loginwindow" {
			continue
		}
		if _, ok := out[uid]; !ok {
			at, _ := LoginWindow(uid)
			out[uid] = at
		}
	}
	return out, nil
}

// IconPerson is whom DesktopLogins' uid names, for LaunchIcon.
func IconPerson(uid uint32) (AppPerson, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return AppPerson{}, err
	}
	return AppPerson{UID: uid, Name: u.Username, Home: u.HomeDir}, nil
}

// LaunchIcon starts ABA's icon (exe --tray) as p, in their login session
// (launchctl asuser) and as them (sudo -u), never with the service's
// rights. Its own lock keeps it to one per person. The run says how it
// ended (sudo and launchctl hand its exit code on).
func LaunchIcon(p AppPerson, exe string) (*IconRun, error) {
	if !filepath.IsAbs(exe) {
		return nil, errors.New("app path must be absolute")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("only the service (root) launches into someone's session")
	}
	uid := strconv.FormatUint(uint64(p.UID), 10)
	cmd := exec.Command("/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-u", "#"+uid, "-H", "--", exe, "--tray")
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan int, 1)
	go func() {
		cmd.Wait()
		done <- cmd.ProcessState.ExitCode() // (-1: ended by a signal)
	}()
	code, over := 0, false
	return &IconRun{ended: func() (bool, int) {
		if !over {
			select {
			case code = <-done:
				over = true
			default:
			}
		}
		return over, code
	}}, nil
}

// RunningIcon finds ABA's icon (exe --tray) already running for uid, one
// this service didn't start: one from before the service restarted, or the
// fresh copy an icon started of itself after an update (becomeNewIcon). Its
// run says it ended once that process is gone (nil: none there). Not the
// service's child, so how it ended isn't known: -1, like an icon ended by
// someone (an icon hidden or switched off has the setting say so).
func RunningIcon(uid uint32, exe string) *IconRun {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", int(uid))
	if err != nil {
		return nil
	}
	want := realPath(exe)
	for _, p := range procs {
		pid := uint32(p.Proc.P_pid)
		if p.Eproc.Ucred.Uid != uid || pid == 0 {
			continue
		}
		img, err := procinfo.ImagePath(pid)
		if err != nil || realPath(img) != want {
			continue
		}
		if cl, err := procinfo.CommandLine(pid); err != nil || !isIconLine(cl) {
			continue
		}
		start := p.Proc.P_starttime
		return &IconRun{ended: func() (bool, int) {
			q, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
			if err != nil || q.Proc.P_pid != int32(pid) || q.Proc.P_starttime != start || q.Proc.P_stat == 5 /* SZOMB */ {
				return true, -1
			}
			return false, 0
		}}
	}
	return nil
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}
