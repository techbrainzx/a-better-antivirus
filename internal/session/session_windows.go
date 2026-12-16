package session

// On Windows the service runs as SYSTEM in session 0, which has no desktop, so
// popups must be launched into the users' sessions with their own tokens.

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const wtsActive = 0

// LaunchInActiveSessions runs exe with args as each active user (not elevated).
// It returns the number of sessions it launched into.
func LaunchInActiveSessions(exe string, args ...string) (int, error) {
	return LaunchWithInput(exe, nil, args...)
}

// LaunchWithInput is LaunchInActiveSessions with input on the program's
// standard input. That's how the service hands an alert to the popup: the
// alert files themselves are for administrators only, and a command line can
// be read by anything running as the same user.
func LaunchWithInput(exe string, input []byte, args ...string) (int, error) {
	ps, err := launchAll(exe, input, args, false)
	return len(ps), err
}

// LaunchPopup is LaunchWithInput for a popup: a program that waits for the
// person (see Popup). It returns one for each session it started in.
func LaunchPopup(exe string, input []byte, args ...string) ([]*Popup, error) {
	return launchAll(exe, input, args, true)
}

// LaunchPopupIn is LaunchPopup for one session.
func LaunchPopupIn(sessionID uint32, exe string, input []byte, args ...string) (*Popup, error) {
	return launch(sessionID, exe, args, input, true)
}

// Popup is a program the service started in someone's session that stays
// until the person answers it: the `aba notify` popup. The service keeps it
// so it can close the ones nobody needs any more (see service/popups.go).
type Popup struct {
	session uint32
	h       windows.Handle // the process; 0 once let go of
}

// Session is the session it shows in.
func (p *Popup) Session() uint32 { return p.session }

// Running reports whether it's still up (not answered, not closed).
func (p *Popup) Running() bool {
	if p == nil || p.h == 0 {
		return false
	}
	ev, err := windows.WaitForSingleObject(p.h, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

// End closes it (if it's still up) and lets go of it.
func (p *Popup) End() {
	if p == nil || p.h == 0 {
		return
	}
	if p.Running() {
		windows.TerminateProcess(p.h, 0)
	}
	windows.CloseHandle(p.h)
	p.h = 0
}

func launchAll(exe string, input []byte, args []string, keep bool) ([]*Popup, error) {
	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &count); err != nil {
		return nil, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	sessions := unsafe.Slice(info, count)
	var out []*Popup
	var firstErr error
	for _, s := range sessions {
		if s.State != wtsActive || s.SessionID == 0 {
			continue
		}
		p, err := launch(s.SessionID, exe, args, input, keep)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("session %d: %w", s.SessionID, err)
			}
			continue
		}
		out = append(out, p)
	}
	return out, firstErr
}

// LaunchWithInputIn is LaunchWithInput for one session.
func LaunchWithInputIn(sessionID uint32, exe string, input []byte, args ...string) error {
	_, err := launch(sessionID, exe, args, input, false)
	return err
}

// launch starts exe in a session; with keep, the Popup it returns holds
// the process (else it holds nothing).
func launch(sessionID uint32, exe string, args []string, input []byte, keep bool) (*Popup, error) {
	return launchFiltered(sessionID, exe, args, input, keep, nil)
}

// LaunchPrivatePopup chooses the payload only after checking the session's
// actual account. A nil payload skips the session altogether.
func LaunchPrivatePopup(id uint32, exe string, choose func(string, bool) []byte, args ...string) (*Popup, error) {
	return launchFiltered(id, exe, args, nil, true, choose)
}

func launchFiltered(sessionID uint32, exe string, args []string, input []byte, keep bool, choose func(string, bool) []byte) (*Popup, error) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	if choose != nil {
		u, err := tok.GetTokenUser()
		if err != nil {
			return nil, err
		}
		verified, role, err := appToken(tok)
		if err != nil {
			return nil, err
		}
		// Verify the same role as the desktop app. The popup itself
		// always starts with the original, unelevated session token.
		if verified != tok {
			verified.Close()
		}
		input = choose(u.User.Sid.String(), role.Elevated())
		if input == nil {
			return nil, nil
		}
	}
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return nil, err
	}
	defer windows.DestroyEnvironmentBlock(env)
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	h, err := start(tok, env, desk, exe, args, input, keep)
	if err != nil {
		return nil, err
	}
	return &Popup{session: sessionID, h: h}, nil
}

// start runs exe with args under tok, with input (if not nil) on its
// standard input. With keep it returns the process's handle (the caller
// closes it); else 0.
func start(tok windows.Token, env, desk *uint16, exe string, args []string, input []byte, keep bool) (windows.Handle, error) {
	parts := []string{syscall.EscapeArg(exe)}
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	cmd, _ := windows.UTF16PtrFromString(strings.Join(parts, " "))
	app, _ := windows.UTF16PtrFromString(exe)
	flags := uint32(windows.CREATE_NO_WINDOW)
	if env != nil {
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
	}
	var pi windows.ProcessInformation

	if input == nil {
		si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk}
		if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false, flags, env, nil, &si, &pi); err != nil {
			return 0, err
		}
		return kept(pi, keep), nil
	}

	// A pipe whose read end, and nothing else of ours, the child inherits.
	var rd, wr windows.Handle
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err := windows.CreatePipe(&rd, &wr, &sa, uint32(len(input)+4096)); err != nil {
		return 0, err
	}
	defer windows.CloseHandle(rd)
	if err := windows.SetHandleInformation(wr, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		windows.CloseHandle(wr)
		return 0, err
	}
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		windows.CloseHandle(wr)
		return 0, err
	}
	defer al.Delete()
	inherit := []windows.Handle{rd}
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherit[0]), unsafe.Sizeof(inherit[0])); err != nil {
		windows.CloseHandle(wr)
		return 0, err
	}
	six := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	six.Cb = uint32(unsafe.Sizeof(six))
	six.Desktop = desk
	six.Flags = windows.STARTF_USESTDHANDLES
	six.StdInput = rd
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, true, flags|windows.EXTENDED_STARTUPINFO_PRESENT, env, nil, &six.StartupInfo, &pi); err != nil {
		windows.CloseHandle(wr)
		return 0, err
	}
	h := kept(pi, keep)
	// The pipe holds the whole input, so this doesn't wait for the child.
	go func() {
		var n uint32
		windows.WriteFile(wr, input, &n, nil)
		windows.CloseHandle(wr)
	}()
	return h, nil
}

// kept closes what CreateProcessAsUser handed back, except the process
// itself when the caller keeps it.
func kept(pi windows.ProcessInformation, keep bool) windows.Handle {
	windows.CloseHandle(pi.Thread)
	if keep {
		return pi.Process
	}
	windows.CloseHandle(pi.Process)
	return 0
}
