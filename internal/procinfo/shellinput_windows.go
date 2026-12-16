package procinfo

import (
	"time"

	"golang.org/x/sys/windows"
)

// shellInputWait is how long asking what a shell's standard input is may
// take. A synchronous handle with a read waiting on it (a shell fed
// through a pipe, waiting for its next command) keeps the question
// waiting; that is taken as fed.
const shellInputWait = 300 * time.Millisecond

// ShellInputOf reads where pid (a shell) takes its commands from: its
// standard input's kind, and whether it was started out of sight. A
// zero ShellInput when it can't be read.
func ShellInputOf(pid uint32) ShellInput {
	sw, err := StartupWindowOf(pid)
	if err != nil {
		return ShellInput{}
	}
	return ShellInput{Hidden: HiddenStart(sw), Fed: stdinFed(pid, sw.StandardInput)}
}

// stdinFed says what the handle hv in pid's handle table is when it isn't
// a console ("" when it is one, or can't be looked at).
func stdinFed(pid uint32, hv uintptr) string {
	if hv == 0 || hv == uintptr(windows.InvalidHandle) || hv&3 == 3 {
		return "" // none, or an old-style console handle
	}
	src, err := open(pid, windows.PROCESS_DUP_HANDLE)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(src)
	var dup windows.Handle
	if windows.DuplicateHandle(src, windows.Handle(hv), windows.CurrentProcess(), &dup, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
		return ""
	}
	got := make(chan uint32, 1)
	go func() {
		t, _ := windows.GetFileType(dup)
		windows.CloseHandle(dup)
		got <- t
	}()
	select {
	case t := <-got:
		return fedKind(t)
	case <-time.After(shellInputWait):
		return "busy" // (the handle is closed once the question comes back)
	}
}

// fedKind names a standard input of file type t that isn't a console.
func fedKind(t uint32) string {
	switch t {
	case windows.FILE_TYPE_PIPE:
		return "a pipe"
	case windows.FILE_TYPE_DISK, windows.FILE_TYPE_REMOTE:
		return "a file"
	}
	return ""
}
