package session

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

type Desktop struct {
	UID  uint32
	Name string
	Env  []string
}

// Desktops lists the person at the screen (none at the login window).
func Desktops() ([]Desktop, error) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil, nil
	}
	d := Desktop{UID: st.Uid}
	if u, err := user.LookupId(strconv.Itoa(int(st.Uid))); err == nil {
		d.Name = u.Username
	}
	return []Desktop{d}, nil
}

// InSession is the command that runs exe with args in uid's login session
// (as root: launchctl asuser keeps the caller's rights).
func InSession(uid uint32, exe string, args ...string) (string, []string) {
	return "/bin/launchctl", append([]string{"asuser", strconv.FormatUint(uint64(uid), 10), exe}, args...)
}
