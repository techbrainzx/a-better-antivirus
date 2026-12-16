package engine

// Check the identity of the WebView2 process and its parent before trusting a read.

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// webViewExe is the program name of WebView2's processes.
const webViewExe = "msedgewebview2.exe"

const webViewSubdir = `\Microsoft\EdgeWebView\Application\`

// webViewHops is how far up from a WebView2 process the app can be: the
// browser process (1), a renderer or helper under it (2), one more for room.
const webViewHops = 3

// webViewRoots are the Program Files folders (from the machine's settings,
// not the environment); nil where there is no WebView2 (macOS, Linux).
var webViewRoots = programFilesRoots

// webViewPlace reports whether image is msedgewebview2.exe directly in a
// version folder of the machine-wide runtime.
func webViewPlace(image string) bool {
	if !strings.EqualFold(baseName(image), webViewExe) {
		return false
	}
	dir := image[:len(image)-len(webViewExe)-1]
	for _, root := range webViewRoots() {
		root = strings.TrimRight(root, `\`)
		if root == "" {
			continue
		}
		prefix := root + webViewSubdir
		if len(dir) <= len(prefix) || !strings.EqualFold(dir[:len(prefix)], prefix) {
			continue
		}
		return versionDir(dir[len(prefix):])
	}
	return false
}

// versionDir reports whether s is a plain version folder name (158.0.4370.45).
func versionDir(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 5 || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

// microsoft reports whether sig is a valid signature by Microsoft.
func microsoft(sig provenance.Result) bool {
	return sig.Valid && provenance.SignedBy(sig.Signer, "^Microsoft Corporation (")
}

// anyOwnRegistered reports whether the service registered any program (the
// walk below is only worth it while one runs).
func (e *Engine) anyOwnRegistered() bool {
	e.own.mu.Lock()
	defer e.own.mu.Unlock()
	return len(e.own.procs) > 0
}

// ownWebView reports whether the running process pid, which started at ct,
// is a WebView2 process of ABA's own app (see the top of this file).
func (e *Engine) ownWebView(pid uint32, ct int64) bool { return e.webViewOfOwnApp(pid, ct, true) }

// OwnWebViewLook reports whether the running process pid is a WebView2 of
// ABA's own app by ownWebView's rule without its last condition (the same
// rights as the app): only for the fast watch's opens of a real store,
// never a pass for a read (see the top of this file).
func (e *Engine) OwnWebViewLook(pid uint32) bool {
	return e.webViewOfOwnApp(pid, e.Ops.CreateTime(pid), false)
}

// webViewOfOwnApp is ownWebView, with or without its same-rights condition.
func (e *Engine) webViewOfOwnApp(pid uint32, ct int64, sameRights bool) bool {
	_, uac := e.Ops.(uacElevation)
	if pid == 0 || ct == 0 || !(uac || e.anyOwnRegistered()) || e.Ops.CreateTime(pid) != ct {
		return false // (not running as that process any more: never by a reused number)
	}
	image, err := e.Ops.ImagePath(pid)
	if err != nil || !webViewPlace(image) || drivenWebView(e.Ops.CommandLine(pid)) {
		return false
	}
	chain, _ := e.trueLive(pid, webViewHops)
	for _, a := range chain {
		if a.Exited || a.Recorded || a.Unconfirmed || a.Claimed != "" || a.CreateTime == 0 || procinfo.ReportOnly(a) {
			return false // (only Windows' own running tree, never a named or recorded parent)
		}
		if e.isRegistered(a.PID, a.CreateTime) || e.uacApp(a.PID, a.CreateTime, a.Image) {
			if sameRights && e.Ops.Elevated(a.PID) && !e.Ops.Elevated(pid) {
				return false
			}
			return microsoft(e.verifyRunning(pid, image))
		}
		if !webViewPlace(a.Image) || !microsoft(e.ancestorSig(a)) {
			return false
		}
	}
	return false
}

// isRegistered reports whether pid, started at ct, is a program the service
// registered (RegisterOwn).
func (e *Engine) isRegistered(pid uint32, ct int64) bool {
	e.own.mu.Lock()
	defer e.own.mu.Unlock()
	return ct != 0 && e.own.procs[ownKey{pid, ct}]
}

// uacElevation is an Ops that can say whether a process runs with the
// elevated half of a UAC split token, and whether a file is ABA's installed
// app in its admin-only place (the service's on Windows).
type uacElevation interface {
	UACElevated(pid uint32) bool
	OwnAppFile(path string) bool
}

// uacApp reports whether pid, started at ct and running image (as the
// caller saw it), is ABA's installed app opened through UAC ("Open ABA",
// the Start menu, the tray): ABA's own, exactly as the app the service
// registers (own.go), and the anchor of its WebView2 (above). All of:
//   - the running process is still that one, and runs the installed app's
//     own file (paths.InstalledApp), in its admin-only place, which only
//     an administrator can change (OwnAppFile);
//   - it runs with the elevated half of a UAC split token (never UAC off,
//     never a not-elevated start of the same file by any program);
//   - no debugging or automation switch on its command line, and its
//     environment readable and holding no WEBVIEW2_* value that could
//     steer its WebView2 (steersWebView: the app's own entries pass).
//
// Why that is enough: a program of the person's runs at medium integrity;
// Windows doesn't let it open a high-integrity process to write its
// memory, start threads in it, debug it or duplicate its handles, nor send
// input or messages to its windows (UIPI). It can't swap the app's file in
// Program Files either. What it can do: start the app itself (UAC asks the
// person first, or an admin set UAC to approve without asking, which gives
// that program the same rights on its own), pass it ABA's few switches,
// and see its windows on the screen. A copy elsewhere, UAC off, a not
// elevated start or a debugging switch: judged as before.
func (e *Engine) uacApp(pid uint32, ct int64, image string) bool {
	u, ok := e.Ops.(uacElevation)
	app := paths.InstalledApp()
	if !ok || pid == 0 || ct == 0 || app == "" || image == "" || !paths.Same(image, app) || e.Ops.CreateTime(pid) != ct {
		return false
	}
	if live, err := e.Ops.ImagePath(pid); err != nil || !paths.Same(live, app) || !u.OwnAppFile(live) {
		return false
	}
	if !u.UACElevated(pid) || drivenWebView(e.Ops.CommandLine(pid)) {
		return false
	}
	env := procEnviron(pid)
	if env == nil {
		return false
	}
	for _, kv := range env {
		name, val, _ := strings.Cut(kv, "=")
		if len(name) >= 9 && strings.EqualFold(name[:9], "WEBVIEW2_") && steersWebView(name, val) {
			return false
		}
	}
	return true
}

func steersWebView(name, val string) bool {
	switch strings.ToUpper(name) {
	case "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS":
		for _, a := range strings.Fields(val) {
			if a != "--disable-gpu" && !strings.HasPrefix(strings.ToLower(a), "--disable-features=") {
				return true
			}
		}
		return false
	case "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE":
		return val != "" && val != "0"
	case "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER":
		return val != ""
	case "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER":
		return val != "" && !webViewPlace(strings.TrimRight(val, `\`)+`\`+webViewExe)
	case "WEBVIEW2_USER_DATA_FOLDER":
		return val != "" && !abaWebViewData(val)
	}
	return true
}

// drivenWebView reports whether a WebView2 command line asks for a way to
// steer it from outside (a debugging port or pipe, DevTools, an extension).
func drivenWebView(cmd string) bool {
	c := strings.ToLower(cmd)
	for _, s := range []string{"--remote-debugging", "--auto-open-devtools", "--load-extension", "--remote-allow-origins", "--enable-automation"} {
		if strings.Contains(c, s) {
			return true
		}
	}
	return false
}
