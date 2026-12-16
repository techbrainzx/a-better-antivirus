package svcctl

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// Status works without admin rights.
func Status() (State, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return Unknown, err
	}
	defer windows.CloseServiceHandle(h)
	name, _ := windows.UTF16PtrFromString(paths.ServiceName)
	s, err := windows.OpenService(h, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return NotInstalled, nil
		}
		return Unknown, err
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &st); err != nil {
		return Unknown, err
	}
	switch st.CurrentState {
	case windows.SERVICE_RUNNING:
		return Running, nil
	case windows.SERVICE_STOPPED:
		return Stopped, nil
	case windows.SERVICE_START_PENDING:
		return Starting, nil
	case windows.SERVICE_STOP_PENDING:
		return Stopping, nil
	}
	return Unknown, nil
}

// InstallOrUpdate registers the service to run exe at boot, as LocalSystem,
// restarting automatically if it ever dies.
func InstallOrUpdate(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(paths.ServiceName)
	if err == nil {
		defer s.Close()
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = fmt.Sprintf(`"%s" service run`, exe)
		c.DisplayName, c.Description, c.StartType = paths.ServiceDisplayName, paths.ServiceDescription, mgr.StartAutomatic
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
	} else {
		s, err = m.CreateService(paths.ServiceName, exe, mgr.Config{
			DisplayName: paths.ServiceDisplayName,
			Description: paths.ServiceDescription,
			StartType:   mgr.StartAutomatic,
		}, "service", "run")
		if err != nil {
			return err
		}
		defer s.Close()
	}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 3600); err != nil {
		return err
	}
	_, err = Harden()
	return err
}

// Who may do what with the service. Windows' default lets every signed-in
// user send a service custom commands ("user-defined control"), and ABA has
// two: "check yourself now" and "a hold was released". So any program running
// as you could keep the service busy checking itself, which delays what it's
// there for. Now only SYSTEM and administrators may; everyone else can still
// see that the service exists and whether it's running (the dashboard needs
// that). Every ABA command that sends one already runs as administrator.
const lockedSDDL = "D:(A;;CCDCLCSWRPWPDTLOCRRCWD;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"

// Harden restricts who may send the service commands (see lockedSDDL) and
// sets its description. Setup calls it as an administrator. The service calls
// it on itself at every start, as SYSTEM: that's how an install made by an
// older version gets it, on its first automatic update. changed reports
// whether anything had to be put right.
func Harden() (changed bool, err error) { return harden(paths.ServiceName, paths.ServiceDescription) }

func harden(name, description string) (changed bool, err error) {
	want, err := windows.SecurityDescriptorFromString(lockedSDDL)
	if err != nil {
		return false, err
	}
	dacl, _, err := want.DACL()
	if err != nil {
		return false, err
	}
	have, err := windows.GetNamedSecurityInfo(name, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("read the service's permissions: %w", err)
	}
	if aces(have.String()) != aces(want.String()) {
		set := func() error {
			return windows.SetNamedSecurityInfo(name, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
		}
		err := set()
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// SYSTEM normally owns the service and an owner may always change
			// permissions. Should something else own it: take it over, then retry.
			if e := takeOwnership(name); e == nil {
				err = set()
			}
		}
		if err != nil {
			return false, fmt.Errorf("restrict the service's permissions: %w", err)
		}
		changed = true
	}

	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return changed, err
	}
	defer windows.CloseServiceHandle(m)
	n, _ := windows.UTF16PtrFromString(name)
	h, err := windows.OpenService(m, n, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_CHANGE_CONFIG)
	if err != nil {
		return changed, fmt.Errorf("open the service to set its description: %w", err)
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close()
	if c, err := s.Config(); err == nil && c.Description == description {
		return changed, nil
	}
	d, _ := windows.UTF16PtrFromString(description)
	info := windows.SERVICE_DESCRIPTION{Description: d}
	if err := windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_DESCRIPTION, (*byte)(unsafe.Pointer(&info))); err != nil {
		return changed, fmt.Errorf("set the service's description: %w", err)
	}
	return true, nil
}

// aces is the part of a security descriptor's text that lists who may do
// what, without the flags in front of it (which Windows adds as it sees fit).
func aces(sddl string) string {
	if i := strings.Index(sddl, "("); i >= 0 {
		return sddl[i:]
	}
	return sddl
}

// takeOwnership makes the account this runs as the owner of the service.
func takeOwnership(name string) error {
	if err := winsec.EnablePrivilege("SeTakeOwnershipPrivilege"); err != nil {
		return err
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(name, windows.SE_SERVICE, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil)
}

func open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(paths.ServiceName)
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

func Start() error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	if st, _ := Status(); st == Running {
		return nil
	}
	someoneStarted := func() bool { st, _ := Status(); return st == Running || st == Starting }
	if err := startPatiently(func() error { return s.Start() }, someoneStarted, 60, time.Sleep); err != nil {
		return err
	}
	err = waitFor(svc.Running, StartWait)
	if err != nil {
		if st, _ := Status(); st == Starting {
			return ErrStillStarting
		}
	}
	return err
}

// startPatiently starts the service, waiting out the moment after a stop
// when Windows says it stopped but its program hasn't ended yet: until it
// has, a start gets "An instance of the service is already running". (An
// update from v0.12.3 rolled back on that in the test.) It tries up to tries
// times, 250 ms apart; a service someone else started meanwhile is fine.
func startPatiently(start func() error, someoneStarted func() bool, tries int, sleep func(time.Duration)) error {
	for i := 1; ; i++ {
		err := start()
		if err == nil || !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
		if someoneStarted() {
			return nil
		}
		if i >= tries {
			return err
		}
		sleep(250 * time.Millisecond)
	}
}

func stop() error {
	m, s, err := open()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	if st, _ := Status(); st == Stopped || st == NotInstalled {
		return nil
	}
	var pid uint32
	stop := func() error {
		if q, err := s.Query(); err == nil {
			pid = q.ProcessId
		}
		_, err := s.Control(svc.Stop)
		return err
	}
	state := func() State { st, _ := Status(); return st }
	// (As long as a start may take: Setup's or an uninstall's stop of a
	// service still starting on a slow PC waits for it, not fails.)
	if err := stopPatiently(stop, state, int(StartWait/(250*time.Millisecond)), time.Sleep); err != nil {
		return err
	}
	if err := waitFor(svc.Stopped, 30*time.Second); err != nil {
		return err
	}
	// Stopped is said a moment before the program ends; whoever stops it to
	// replace it or start it again wants it gone.
	return waitGone(pid, 15*time.Second)
}

// stopPatiently sends stop until Windows takes it. A service that is still
// starting (just installed, or restarted a moment ago) can't take a stop
// yet: Windows answers "the requested control is not valid" (or "cannot
// accept control" while it is already stopping), so the stop is tried
// again every 250 ms, up to tries times. If it ends meanwhile, that's done.
func stopPatiently(stop func() error, state func() State, tries int, sleep func(time.Duration)) error {
	for i := 1; ; i++ {
		err := stop()
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_INVALID_SERVICE_CONTROL) && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			return err
		}
		if st := state(); st == Stopped || st == NotInstalled {
			return nil
		}
		if i >= tries {
			return err
		}
		sleep(250 * time.Millisecond)
	}
}

// waitGone waits until process pid has ended, for at most d.
func waitGone(pid uint32, d time.Duration) error {
	if pid == 0 {
		return nil // no process reported by the service manager
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil // gone already
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	result, err := windows.WaitForSingleObject(h, uint32(d/time.Millisecond))
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("service process %d didn't exit within %v", pid, d)
	}
	return nil
}

func Delete() error {
	expectStop(config.StopByABA)
	if err := Stop(); err != nil {
		return err
	}
	m, s, err := open()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	return s.Delete()
}

// How each Signal travels to the service: as a service control code. (Custom
// codes are 128-255.)
const (
	ControlCheckNow       svc.Cmd = 128
	ControlReleased       svc.Cmd = 129
	ControlRepairWebView2 svc.Cmd = 130
)

func RequestWebView2Repair() error {
	if st, _ := Status(); st != Running {
		return fmt.Errorf("ABA's service isn't running (%s)", st)
	}
	return Control(ControlRepairWebView2)
}

// Send tells the running service something (see Signal).
func Send(sig Signal) error {
	switch sig {
	case Reload:
		return Control(svc.ParamChange)
	case CheckNow:
		return Control(ControlCheckNow)
	case Released:
		return Control(ControlReleased)
	}
	return fmt.Errorf("unknown signal %d", sig)
}

// Control sends a control code (e.g. svc.ParamChange to reload config).
func Control(c svc.Cmd) error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	_, err = s.Control(c)
	return err
}

func waitFor(want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		m, s, err := open()
		if err != nil {
			return err
		}
		q, err := s.Query()
		s.Close()
		m.Disconnect()
		if err != nil {
			return err
		}
		if q.State == want {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service did not reach the expected state within %v (see %s)", timeout, paths.LogFile())
}

// Name is how the service is listed: in services.msc and Task Manager's
// Services tab ("File Access Monitor"), and its key name.
func Name() string { return paths.ServiceDisplayName + " (" + paths.ServiceName + ")" }

// Program is the program the service is registered to run, as Windows has it
// (works without admin rights: signed-in users may read the service's
// settings, see lockedSDDL).
func Program() (string, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(h)
	name, _ := windows.UTF16PtrFromString(paths.ServiceName)
	sh, err := windows.OpenService(h, name, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return "", err
	}
	s := &mgr.Service{Name: paths.ServiceName, Handle: sh}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return "", err
	}
	return firstArg(c.BinaryPathName), nil
}

// Enabled reports whether the service starts with Windows (automatic; not
// manual or disabled).
func Enabled() (bool, error) {
	m, s, err := open()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return false, err
	}
	return c.StartType == mgr.StartAutomatic, nil
}

// startBlocked: the service is set to Disabled, so Windows won't start it.
func startBlocked() error {
	m, s, err := open()
	if err != nil {
		return nil // not there, or can't look: the start itself will say
	}
	defer m.Disconnect()
	defer s.Close()
	if c, err := s.Config(); err == nil && c.StartType == mgr.StartDisabled {
		return fmt.Errorf("it is set to Disabled in Windows' services, so Windows won't start it")
	}
	return nil
}

// KillHung ends a service that runs but has stopped responding (its process,
// not a stop request, which a hung service doesn't answer). Its process
// ending without reporting that it stopped is a failure to Windows, so the
// service's recovery actions start it again (InstallOrUpdate). Only the stop
// check (as SYSTEM) calls it, at most three times an hour
// (offwatch.HangRestarts).
func KillHung() error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	q, err := s.Query()
	if err != nil {
		return err
	}
	if q.ProcessId == 0 {
		return errors.New("the service has no process")
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, q.ProcessId)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return err
	}
	// Ended only once it has: a process a debugger holds is told to end
	// and doesn't until the debugger lets go (final Windows run, line 19).
	if ev, err := windows.WaitForSingleObject(h, 15000); err != nil || ev != windows.WAIT_OBJECT_0 {
		return errors.New("its process didn't end (something holds it)")
	}
	return nil
}

// LastEnd: systemd's note of why the last run ended (Linux only: see
// svcctl_linux.go); launchd and Windows' service manager keep none that
// this needs (a restart by them is told as the service ending).
func LastEnd() (why string, at time.Time) { return "", time.Time{} }
