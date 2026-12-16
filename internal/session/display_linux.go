package session

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/loginscreen"
)

// DisplayPIDEnv names the process the app's screen must be answered by.
const DisplayPIDEnv = "ABA_DISPLAY_PID"

// screen is a display vouched for: the variables the app needs, and the
// process that answers it.
type screen struct {
	env []string
	pid int
}

// controllerOf is session s as the shared rule needs it, with logind's
// controller (none if the system bus can't be asked).
func controllerOf(s loginSession) loginscreen.Session {
	ls := loginscreen.Session{ID: s.ID, Type: s.Type, Display: s.Display}
	conn, err := loginscreen.SystemBus(nil)
	if err != nil {
		return ls
	}
	defer conn.Close()
	loginscreen.Controller(nil, conn, &ls)
	return ls
}

// listener is who answers the Unix socket at addr ("@…" abstract): its pid
// and uid, as the kernel says (SO_PEERCRED of a connection to it).
func listener(addr string) (pid int, uid uint32, err error) {
	c, err := net.DialTimeout("unix", addr, 2*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *unix.Ucred
	var cerr error
	raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if cerr != nil {
		return 0, 0, cerr
	}
	return int(cred.Pid), cred.Uid, nil
}

var waylandRe = regexp.MustCompile(`^wayland-[0-9]{1,3}$`)
var x11Re = regexp.MustCompile(`^:([0-9]{1,3})(\.[0-9]+)?$`)

// trustedScreen is session s's screen, if root can vouch for it.
func trustedScreen(s loginSession, uid uint32, xauth string) (screen, error) {
	ls := controllerOf(s)
	procs := loginscreen.ProcFS{}
	switch s.Type {
	case "wayland":
		if ls.Controller == 0 {
			return screen{}, errors.New("the session has no controller")
		}
		rt := filepath.Join("/run/user", strconv.FormatUint(uint64(uid), 10))
		ents, err := os.ReadDir(rt)
		if err != nil {
			return screen{}, err
		}
		for _, e := range ents {
			if !waylandRe.MatchString(e.Name()) || !ownSocket(filepath.Join(rt, e.Name()), uid) {
				continue
			}
			addr := filepath.Join(rt, e.Name())
			pid, puid, err := listener(addr)
			if err == nil && loginscreen.Answers(ls, uid, loginscreen.Peer{PID: pid, UID: puid, Socket: addr}, procs) {
				return screen{env: []string{"WAYLAND_DISPLAY=" + e.Name(), "XDG_SESSION_TYPE=wayland", "GDK_BACKEND=wayland"}, pid: pid}, nil
			}
		}
		return screen{}, errors.New("no Wayland socket of the session's compositor")
	case "x11":
		var cands []int
		if m := x11Re.FindStringSubmatch(s.Display); m != nil {
			n, _ := strconv.Atoi(m[1])
			cands = append(cands, n)
		}
		for n := 0; n < 16; n++ {
			cands = append(cands, n)
		}
		for _, n := range cands {
			addr := fmt.Sprintf("@/tmp/.X11-unix/X%d", n)
			pid, puid, err := listener(addr)
			if err != nil {
				continue
			}
			if loginscreen.Answers(ls, uid, loginscreen.Peer{PID: pid, UID: puid, Socket: addr}, procs) {
				env := []string{fmt.Sprintf("DISPLAY=:%d", n), "XDG_SESSION_TYPE=x11", "GDK_BACKEND=x11"}
				if xauth != "" {
					env = append(env, "XAUTHORITY="+xauth) // only how to log in to it, not which one
				}
				return screen{env: env, pid: pid}, nil
			}
		}
		return screen{}, errors.New("no X server of the session")
	}
	return screen{}, fmt.Errorf("a %s session", s.Type)
}
