package session

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// LaunchIconIn starts ABA's icon (exe --tray) in a session as its person,
// as LaunchWithInputIn does, and keeps hold of the process: the run says
// how it ended (its exit code: End task gives 1, a crash an exception code).
func LaunchIconIn(sessionID uint32, exe string) (*IconRun, error) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return nil, err
	}
	defer windows.DestroyEnvironmentBlock(env)
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	cmd, _ := windows.UTF16PtrFromString(syscall.EscapeArg(exe) + " --tray")
	app, _ := windows.UTF16PtrFromString(exe)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false, windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, env, nil, &si, &pi); err != nil {
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	h := pi.Process
	return &IconRun{
		ended: func() (bool, int) {
			if h == 0 {
				return true, -1
			}
			if ev, err := windows.WaitForSingleObject(h, 0); err != nil || ev != windows.WAIT_OBJECT_0 {
				return false, 0
			}
			var code uint32
			if windows.GetExitCodeProcess(h, &code) != nil {
				return true, -1
			}
			return true, int(int32(code))
		},
		close: func() {
			if h != 0 {
				windows.CloseHandle(h)
				h = 0
			}
		},
	}, nil
}
