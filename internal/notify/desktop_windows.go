package notify

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// toastScript is the PowerShell that shows the notification whose XML it
// finds in the ABA_TOAST_XML environment variable, from app ID appID: the
// same plain script every time (no encoded command, PR #49), whose only
// part that varies is one literal of a fixed two (powershellAppID or
// paths.ToastAppID). What an alert says reaches it only as data: the XML
// is built and escaped in Go (toastXML), and a toast's XML can't run
// anything; never as part of the command.
func toastScript(appID string) string {
	return `[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; ` +
		`[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]; ` +
		`$x = New-Object Windows.Data.Xml.Dom.XmlDocument; ` +
		`$x.LoadXml($env:ABA_TOAST_XML); ` +
		`$id = '` + appID + `'; ` +
		`$t = [Windows.UI.Notifications.ToastNotification]::new($x); ` +
		`$g = $env:ABA_TOAST_TAG; if ($g) { $t.Tag = $g; $t.Group = 'aba' }; ` +
		`$n = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id); $n.Show($t); ` +
		`if ($g) { $c = $false; ` +
		`$e = [System.Threading.EventWaitHandle]::new($false, [System.Threading.EventResetMode]::ManualReset, ('` + hideEventPrefix + `' + $g), [ref]$c); ` +
		`if ($c -and $e.WaitOne(1000 * [int]$env:ABA_TOAST_HOLD)) { try { $n.Hide($t) } catch {} } }`
}

// A toast still showing as a banner is only taken off the screen by
// ToastNotifier.Hide, called with the very toast that was shown: removing
// it from the notification centre (History.Remove, withdrawScript) leaves
// a banner up (Windows test 2026-12-10: a banner stayed next to two newer
// ones after its alert was answered). So the PowerShell that shows a
// tagged toast (one about an alert that waits for an answer) stays, idle,
// as long as its banner can still be on screen, waiting on an event named
// after the tag in the person's session; Withdraw sets that event and the
// sender calls Hide. It only waits on an event it made itself (a name
// already taken by someone else is never trusted).
const hideEventPrefix = `Local\ABA-toast-`

// How long the sender of a tagged toast stays to take its banner down:
// a "reminder" (w.Stay) stays on screen until the person acts, so half an
// hour; any other banner goes to the notification centre on its own after
// at most 5 minutes (the longest Windows' "dismiss notifications after"
// setting allows), and History.Remove handles it there.
const (
	holdStay   = 30 * time.Minute
	holdBanner = 6 * time.Minute
)

// hideShown asks the sender of each toast of alert id still on screen to
// take its banner down (see hideEventPrefix). None waiting is nothing to
// do: the sender has gone (it was never kept, or its time was up), and
// only the notification centre's copy is left, which History.Remove takes.
func hideShown(id string) {
	for _, tag := range tagsOf(id) {
		name, err := windows.UTF16PtrFromString(hideEventPrefix + tag)
		if err != nil {
			continue
		}
		h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
		if err != nil {
			continue
		}
		windows.SetEvent(h)
		windows.CloseHandle(h)
	}
}

// withdrawScript is the PowerShell that takes down, from the screen and the
// notification centre, the toasts of the alert whose ID it finds in
// ABA_TOAST_TAG (withdraw.go): the current tag (the ID), the previous tag
// (the ID and "-r") and the follow-ups' (the ID and "-f"), all in Group "aba", from app ID appID. Plain text,
// the same every time, like toastScript; a tag that isn't there is
// nothing to do.
func withdrawScript(appID string) string {
	return `[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; ` +
		`$h = [Windows.UI.Notifications.ToastNotificationManager]::History; ` +
		`$id = '` + appID + `'; ` +
		`$g = $env:ABA_TOAST_TAG; ` +
		`foreach ($t in @($g, ($g + '` + previousSuffix + `'), ($g + '` + followSuffix + `'))) { try { $h.Remove($t, 'aba', $id) } catch {} }`
}

// powershellAppID is who a notification is from when ABA's own app ID isn't
// registered (an install from before, not refreshed yet): Windows always
// shows PowerShell's.
const powershellAppID = `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`

// toastAppID is ABA's own app ID ("ABA" and its gem, registered by the
// install: see install.registerToast) when it's there, else PowerShell's.
func toastAppID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Classes\AppUserModelId\`+paths.ToastAppID, registry.QUERY_VALUE)
	if err != nil {
		return powershellAppID
	}
	defer k.Close()
	if name, _, err := k.GetStringValue("DisplayName"); err != nil || name == "" {
		return powershellAppID
	}
	return paths.ToastAppID
}

// Show shows a notification (best effort, non-blocking): its coloured
// badge from the program folder (install.registerToast puts them there),
// its buttons where the app and the aba-alert link are there to open.
func Show(w Words) {
	hold := holdBanner
	if w.Stay {
		hold = holdStay
	}
	if out, err := toastRun(toastCmd(toastXML(w, lookHere(w)), w.Tag, hold)); err != nil {
		lastToastErr = fmt.Sprintf("%v %s", err, out)
	}
}

// Withdraw takes down the toasts of alert id (withdraw.go).
func Withdraw(id string) {
	if !ValidWithdraw(id) {
		return
	}
	hideShown(id)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", withdrawScript(toastAppID()))
	cmd.Env = append(os.Environ(), "ABA_TOAST_TAG="+id)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := toastRun(cmd); err != nil {
		lastToastErr = fmt.Sprintf("%v %s", err, out)
		return
	}
	// Wait for it (a while at most): the notify command ends after this.
	if cmd.Process != nil {
		end := make(chan struct{})
		go func() { cmd.Wait(); close(end) }()
		select {
		case <-end:
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
		}
	}
}

// Toast shows a notification about a catch with only a title and a body.
func Toast(title, body string) { Show(Words{Style: StyleWarn, Head: title, Body: body, Alarm: true}) }

// Note shows a notification that's only news.
func Note(title, body string) { Show(Words{Style: StyleNote, Head: title, Body: body}) }

// lookHere is what this PC has for w's toast.
func lookHere(w Words) toastLook {
	var l toastLook
	badge := ToastArt(w.Style)
	dir := paths.InstallDir()
	if fileThere(filepath.Join(dir, badge)) {
		l.Badge = filepath.Join(dir, badge)
	}
	l.Buttons = w.Alert != "" && len(w.Buttons) > 0 && AppAvailable() && protocolRegistered() && len(LinkTakenOver()) == 0
	return l
}

func fileThere(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// protocolRegistered: the aba-alert link opens the installed app
// (install.registerToast). The machine-wide key is the one checked here; a
// per-user one, which Windows would prefer, turns the buttons off
// (LinkTakenOver, docs/notifications.md).
func protocolRegistered() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Classes\`+ProtocolScheme+`\shell\open\command`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	cmd, _, err := k.GetStringValue("")
	return err == nil && strings.Contains(strings.ToLower(cmd), strings.ToLower(paths.InstalledApp()))
}

// toastCmd is the PowerShell run that shows one notification, tagged with
// tag ("" for none: see withdraw.go); a tagged one's sender stays up to
// hold to take its banner down (hideEventPrefix).
func toastCmd(toast, tag string, hold time.Duration) *exec.Cmd {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", toastScript(toastAppID()))
	cmd.Env = os.Environ()
	if validTag(tag) {
		cmd.Env = append(cmd.Env, "ABA_TOAST_HOLD="+strconv.Itoa(int(hold/time.Second)), "ABA_TOAST_TAG="+tag)
	}
	cmd.Env = append(cmd.Env, "ABA_TOAST_XML="+oneLine(toast))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

func messageBox(title, text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	r, _ := windows.MessageBox(0, t, c, flags|mbTopmost|mbSetForeground)
	return r
}

// RunElevated starts aba with args via a UAC prompt (the click is the proof
// a human, not malware, asked for it).
func RunElevated(exe string, args ...string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(strings.Join(quoteAll(args), " "))
	return windows.ShellExecute(0, verb, file, a, nil, windows.SW_SHOWNORMAL)
}

func quoteAll(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = syscall.EscapeArg(a)
	}
	return out
}

// toastRun is swapped in tests to capture PowerShell's output.
var toastRun = func(cmd *exec.Cmd) ([]byte, error) { return nil, cmd.Start() }

var lastToastErr string

// vouchLabel names what vouches for a program, in an alert's details.
const vouchLabel = "Signature"

// elevatePrompt names the window RunElevated brings up (see desktop_darwin.go).
const elevatePrompt = `Windows' own "Do you want to allow this app to make changes" question`
