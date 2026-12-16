package cli

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// Never fall back to SYSTEM for an automatic read. Wait for a matching
// unelevated session, even if another desktop is active.
func protectedToken(sid string) (windows.Token, error) {
	if err := winsec.EnablePrivilege("SeTcbPrivilege"); err != nil {
		return 0, err
	}
	ids, err := session.ActiveSessions()
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		var tok windows.Token
		if windows.WTSQueryUserToken(id, &tok) != nil {
			continue
		}
		user, err := tok.GetTokenUser()
		if err == nil && user.User.Sid.String() == sid && !tok.IsElevated() {
			return tok, nil
		}
		tok.Close()
	}
	return 0, errors.New("waiting for the protected desktop")
}

func automaticReady(who config.UserInfo, target string) bool {
	tok, err := protectedToken(who.SID)
	if err != nil {
		return false
	}
	tok.Close()
	_, skip := safefile.Stat(target)
	return skip == ""
}

func startBaitReader(self []byte, target, sid string) (*testReader, error) {
	return launchCopy(self, sid, true, "test-reader", "--", target)
}

func (r *testReader) creationFlags() uint32 {
	if r.gated {
		return windows.CREATE_NO_WINDOW | windows.CREATE_SUSPENDED
	}
	return windows.CREATE_NO_WINDOW
}

func (r *testReader) startAsProtectedUser(sid, cmdline string) error {
	tok, err := protectedToken(sid)
	if err != nil {
		return err
	}
	defer tok.Close()
	app, _ := windows.UTF16PtrFromString(r.exe)
	cmd, _ := windows.UTF16PtrFromString(cmdline)
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false, r.creationFlags()|windows.CREATE_UNICODE_ENVIRONMENT, env, nil, &si, &pi); err != nil {
		return err
	}
	return r.started(&pi, "as the protected user")
}

func (r *testReader) release() error {
	_, err := windows.ResumeThread(r.thread)
	windows.CloseHandle(r.thread)
	r.thread = 0
	return err
}
