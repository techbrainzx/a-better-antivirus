package appsec

// What's wrong with the WebView2 runtime when the app can't use it, said
// plainly, and the repair for the one case ABA can put right itself.
//
// The case that prompted it: tools that remove Edge ("debloat" tools) take
// ownership of Microsoft's folders under Program Files, or give the person
// full control over them. WebView2 then lives in a folder any program
// running as the person can change, and ABA's check (CheckAdminOnly)
// rightly refuses it: such a program could swap the runtime and take over
// ABA's elevated window. ABA's service (SYSTEM) can put the normal Windows
// permissions back on the runtime's own folder, Microsoft\EdgeWebView,
// the way an administrator would with
//
//	takeown /F "<EdgeWebView>" /R /A /D Y
//	icacls "<EdgeWebView>" /reset /T /C /Q
//
// and nothing else: the folder comes from HKLM (never from a request), no
// link or junction is followed, and afterwards the runtime's files must be
// signed by Microsoft (they were writable: they may have been swapped).
//
// The pure parts (here) are tested on every system; the Windows calls are
// in runtimefix_windows.go.

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// RuntimeKind says what's wrong with the WebView2 runtime, for the message
// the person gets.
type RuntimeKind string

const (
	// KindPermissions: someone other than SYSTEM, Administrators and
	// TrustedInstaller may change the runtime's own folder
	// (Microsoft\EdgeWebView) or something in it. ABA can fix this.
	KindPermissions RuntimeKind = "permissions"
	// KindPermissionsAbove: the same, for a folder above it (Program Files
	// itself, or its Microsoft folder), which ABA doesn't touch.
	KindPermissionsAbove RuntimeKind = "permissions-above"
	// KindLink: a link or junction on the way to the runtime.
	KindLink RuntimeKind = "link"
	// KindMissing: no machine-wide runtime, or one with files missing.
	KindMissing RuntimeKind = "missing"
	// KindPerUser: only a runtime for the person's own account (in their
	// AppData), which ABA never uses.
	KindPerUser RuntimeKind = "per-user"
	// KindPlace: the machine-wide runtime is registered somewhere other than
	// Program Files.
	KindPlace RuntimeKind = "place"
	// KindTampered: after its folder was writable, a file of the runtime
	// isn't signed by Microsoft.
	KindTampered RuntimeKind = "tampered"
	// KindOther: anything else (a check that couldn't be made).
	KindOther RuntimeKind = "other"
)

// ErrLink and ErrWritable are what CheckAdminOnly's errors wrap for a link
// or junction and for something others may change.
var (
	ErrLink     = errors.New("is a link or junction")
	ErrWritable = errors.New("may be changed by someone other than an administrator")
)

// RuntimeError is why the WebView2 runtime can't be used: a kind for the
// person, and the technical detail (Err) for the details line and the log.
type RuntimeError struct {
	Kind RuntimeKind
	// Path is the file or folder at fault, if one is.
	Path string
	// Root is the runtime's own folder (<Program Files>\Microsoft\EdgeWebView)
	// for KindPermissions: what the repair works on, and what the
	// administrator's commands name.
	Root string
	Err  error
}

func (e *RuntimeError) Error() string {
	if e.Err == nil {
		return "WebView2 runtime: " + string(e.Kind)
	}
	return e.Err.Error()
}

func (e *RuntimeError) Unwrap() error { return e.Err }

// Fixable reports whether ABA can repair this itself (the "Fix it" button).
func (e *RuntimeError) Fixable() bool { return e.Kind == KindPermissions && e.Root != "" }

// Commands are what an administrator can type to put it right (in a
// terminal opened as administrator), if anything: for the runtime's own
// folder, FixCommands; for the Microsoft folder above it (which ABA never
// changes), the same for that one folder only, not what's in it.
func (e *RuntimeError) Commands() []string {
	switch {
	case e.Root == "":
		return nil
	case e.Kind == KindPermissions:
		return FixCommands(e.Root)
	case e.Kind == KindPermissionsAbove:
		return []string{
			`takeown /F "` + e.Root + `" /A`,
			`icacls "` + e.Root + `" /reset`,
		}
	}
	return nil
}

// aboveRoot is the Microsoft folder that holds the runtime's own folder
// root (<Program Files>\Microsoft\EdgeWebView), "" if root isn't one.
func aboveRoot(root string) string {
	i := strings.LastIndex(root, `\`)
	if i < 0 || !strings.EqualFold(root[i+1:], "EdgeWebView") {
		return ""
	}
	return root[:i]
}

// AsRuntimeError gives err as a RuntimeError, KindOther when it isn't one.
func AsRuntimeError(err error) *RuntimeError {
	var re *RuntimeError
	if errors.As(err, &re) {
		return re
	}
	return &RuntimeError{Kind: KindOther, Err: err}
}

// classifyCheck is the kind for CheckAdminOnly failing on path, where root
// is the runtime's own folder (Microsoft\EdgeWebView).
func classifyCheck(path, root string, err error) RuntimeKind {
	switch {
	case errors.Is(err, ErrLink):
		return KindLink
	case errors.Is(err, ErrWritable):
		if root != "" && InsideRoot(root, path) {
			return KindPermissions
		}
		return KindPermissionsAbove
	case errors.Is(err, fs.ErrNotExist):
		return KindMissing
	}
	return KindOther
}

// EdgeWebViewSubdir is the runtime's own folder under Program Files:
// everything the repair may touch is in it.
const EdgeWebViewSubdir = `Microsoft\EdgeWebView`

// RepairRoot is the folder the repair works on for the runtime folder dir
// (<root>\Microsoft\EdgeWebView\Application\<version>, as
// ValidateRuntimeDir accepts it): <root>\Microsoft\EdgeWebView, for the
// Program Files folder dir is under. It refuses anything else.
func RepairRoot(dir string, roots []string) (string, error) {
	if err := ValidateRuntimeDir(dir, roots); err != nil {
		return "", err
	}
	for _, root := range roots {
		root = strings.TrimRight(root, `\`)
		if root == "" || cleanWinPath(root) != nil {
			continue
		}
		prefix := root + `\` + EvergreenSubdir + `\`
		if len(dir) > len(prefix) && strings.EqualFold(dir[:len(prefix)], prefix) {
			return dir[:len(root)] + `\` + EdgeWebViewSubdir, nil
		}
	}
	return "", fmt.Errorf("%w: %s (not under Program Files)", ErrUntrustedRuntime, dir)
}

// InsideRoot reports whether p is root or something inside it (Windows
// paths, compared ignoring case). Both must be absolute paths on a drive
// with no empty, "." or ".." parts and no ":" past the drive.
func InsideRoot(root, p string) bool {
	if !plainAbs(root) || !plainAbs(p) {
		return false
	}
	root = strings.TrimRight(root, `\`)
	if strings.EqualFold(p, root) {
		return true
	}
	return len(p) > len(root) && p[len(root)] == '\\' && strings.EqualFold(p[:len(root)], root)
}

// namesInEdge: every one of a file's names (as Windows lists them: from
// the volume's root, without the drive) is in Microsoft's Edge, EdgeCore
// or EdgeWebView folder inside ms (Program Files' Microsoft folder).
func namesInEdge(ms, vol string, names []string) bool {
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		p, in := vol+n, false
		for _, d := range []string{"Edge", "EdgeCore", "EdgeWebView"} {
			in = in || InsideRoot(ms+`\`+d, p)
		}
		if !in {
			return false
		}
	}
	return true
}

// plainAbs: X:\a\b with nothing that could lead elsewhere ("..", a stream).
// (Unlike cleanWinPath it allows "~": a long name may have one.)
func plainAbs(p string) bool {
	if !driveRe.MatchString(p) {
		return false
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if !plainName(part) {
			return false
		}
	}
	return true
}

// plainName: one part of a path, as a folder listing may give it: not
// empty, "." or "..", with no separator, stream (":"), wildcard or NUL.
func plainName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `\/:*?"<>|`+"\x00")
}

// FixCommands are what an administrator can type instead (a terminal opened
// as administrator), when ABA's service can't do it: the owner back to
// Administrators first, then the access lists reset to what they inherit
// (in that order, so an inherited CREATOR OWNER entry goes to
// Administrators, not to whoever took the folder over).
func FixCommands(root string) []string {
	return []string{
		`takeown /F "` + root + `" /R /A /D Y`,
		`icacls "` + root + `" /reset /T /C /Q`,
	}
}

// WebView2Download is where Microsoft offers the WebView2 runtime.
const WebView2Download = "https://developer.microsoft.com/microsoft-edge/webview2/"

const (
	WordsTitle        = "ABA's window can't open safely"
	WordsStillRunning = "Your protection is still running. Only ABA's window is held back."
	WordsPermissions  = "A cleanup or \"debloat\" tool changed the Windows permissions on WebView2 (the part of Windows that draws ABA's window), so other programs could tamper with it. ABA can put the normal Windows permissions back."
	WordsAbove        = "A cleanup or \"debloat\" tool changed the Windows permissions on a folder that holds WebView2 (the part of Windows that draws ABA's window), so other programs could tamper with it. ABA only repairs WebView2's own folder: an administrator needs to put this folder's normal permissions back."
	WordsLink         = "WebView2 (the part of Windows that draws ABA's window) is reached through a link that leads somewhere else, so ABA can't trust it. Reinstall the WebView2 runtime from Microsoft."
	WordsMissing      = "WebView2 (the part of Windows that draws ABA's window) is missing or incomplete on this PC. A tool that removes Edge may have taken it out. Install the WebView2 runtime from Microsoft, then open ABA again."
	WordsPerUser      = "WebView2 (the part of Windows that draws ABA's window) is installed only for your account. ABA needs the copy for the whole PC, which only administrators can change. Install the WebView2 runtime from Microsoft as an administrator, then open ABA again."
	WordsPlace        = "WebView2 (the part of Windows that draws ABA's window) is set up in an unusual folder outside Program Files, so ABA can't trust it. Reinstall the WebView2 runtime from Microsoft."
	WordsTampered     = "Some of WebView2's files (WebView2 is the part of Windows that draws ABA's window) aren't signed by Microsoft. While its permissions were open, another program may have changed them. Reinstall the WebView2 runtime from Microsoft before you open ABA again."
	WordsOther        = "ABA couldn't check WebView2 (the part of Windows that draws ABA's window). The details say why."
	WordsFix          = "Fix it"
	WordsFixNote      = "Put back the normal Windows permissions on WebView2's folder"
	WordsFixing       = "Putting back the normal Windows permissions on WebView2..."
	WordsFixFailed    = "ABA couldn't put the permissions back."
	WordsAdminCan     = "An administrator can do it in a terminal opened as administrator:"
	WordsNoService    = "ABA's background service didn't answer, so it can't do this for you. An administrator can, in a terminal opened as administrator:"
	WordsGetIt        = "Get it from Microsoft:"
	WordsCopy         = "Press Ctrl+C to copy this message."
)

// Words is the English for kind (the app looks its translation up by it).
func Words(kind RuntimeKind) string {
	switch kind {
	case KindPermissions:
		return WordsPermissions
	case KindPermissionsAbove:
		return WordsAbove
	case KindLink:
		return WordsLink
	case KindMissing:
		return WordsMissing
	case KindPerUser:
		return WordsPerUser
	case KindPlace:
		return WordsPlace
	case KindTampered:
		return WordsTampered
	}
	return WordsOther
}

// WantsDownload reports whether the person is sent to Microsoft's WebView2
// download for kind.
func WantsDownload(kind RuntimeKind) bool {
	switch kind {
	case KindLink, KindMissing, KindPerUser, KindPlace, KindTampered:
		return true
	}
	return false
}

// Doctor is what `aba doctor` says about err (English, on one line): the
// plain words, then the detail.
func Doctor(err error) string {
	re := AsRuntimeError(err)
	s := Words(re.Kind) + " " + WordsStillRunning
	if WantsDownload(re.Kind) {
		s += " " + WordsGetIt + " " + WebView2Download
	}
	if c := re.Commands(); len(c) > 0 && !re.Fixable() {
		s += " " + WordsAdminCan + " " + strings.Join(c, " && ")
	}
	if re.Err != nil {
		s += " (" + re.Err.Error() + ")"
	}
	return s
}
