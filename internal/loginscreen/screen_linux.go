package loginscreen

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// systemBusSockets are the system bus daemon's fixed addresses (root's
// folders). DBUS_SYSTEM_BUS_ADDRESS is never read: whoever can set a
// variable for a program could otherwise hand it a bus of their own, which
// answers every question about sessions as they like.
var systemBusSockets = []string{"/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket"}

// SystemBus is a private connection to the system bus at its fixed address,
// answered by root, signed in and named (Auth, Hello). Close it when done.
func SystemBus(ctx context.Context) (*dbus.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error = errors.New("no system bus")
	for _, path := range systemBusSockets {
		d := net.Dialer{Timeout: 2 * time.Second}
		c, err := d.DialContext(ctx, "unix", path)
		if err != nil {
			lastErr = err
			continue
		}
		uc := c.(*net.UnixConn)
		if uid, err := peerUID(uc); err != nil || uid != 0 {
			uc.Close()
			lastErr = fmt.Errorf("%s isn't answered by root", path)
			continue
		}
		conn, err := dbus.ConnectUnix(uc, dbus.WithContext(ctx))
		if err != nil {
			uc.Close()
			return nil, err
		}
		return conn, nil
	}
	return nil, lastErr
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

var (
	sessionIDRe = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)
	busNameRe   = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)
)

// ParseController is the bus name a logind session file records as the
// session's controller ("" if none).
func ParseController(state string) string {
	sc := bufio.NewScanner(strings.NewReader(state))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CONTROLLER="); ok && busNameRe.MatchString(v) {
			return v
		}
	}
	return ""
}

// Controller fills in s.Controller and s.Recorded from logind's record of
// session s.ID (/run/systemd/sessions, root's and readable by all) and the
// bus daemon's word for which process holds that name.
func Controller(ctx context.Context, conn *dbus.Conn, s *Session) error {
	s.Controller, s.Recorded = 0, false
	if !sessionIDRe.MatchString(s.ID) {
		return fmt.Errorf("odd session id %q", s.ID)
	}
	b, err := os.ReadFile(filepath.Join("/run/systemd/sessions", s.ID))
	if err != nil {
		return err
	}
	name := ParseController(string(b))
	if name == "" {
		return nil
	}
	s.Recorded = true
	if ctx == nil {
		ctx = context.Background()
	}
	var pid uint32
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixProcessID", 0, name).Store(&pid); err != nil {
		return err
	}
	s.Controller = int(pid)
	return nil
}

// ProcFS reads Procs from /proc.
type ProcFS struct{}

func (ProcFS) Parent(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

func (ProcFS) Cgroup(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "0::"); ok {
			return v
		}
	}
	return ""
}
