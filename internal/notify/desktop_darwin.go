package notify

// Notifications, questions and administrator prompts on macOS: the
// notifications from ABA.app (Show), the rest through AppleScript
// (osascript), which every Mac has. These run in the person's own
// session, as them: the service starts the popup there (package session).

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// osascript runs an AppleScript that takes its text as arguments (never
// pasted into the script, so nothing in an alert can change what it does).
func osascript(lines []string, args ...string) (string, error) {
	var a []string
	for _, l := range lines {
		a = append(a, "-e", l)
	}
	cmd := exec.Command("/usr/bin/osascript", append(a, args...)...)
	var out bytes.Buffer
	cmd.Stdout = &out
	done, err := startKid(cmd)
	if err == nil {
		err = cmd.Wait()
	}
	done()
	return strings.TrimSpace(out.String()), err
}

// Show shows a notification: the headline as its title, the sentence as
// its text, the reason on a line of its own. It comes from ABA.app, with
// ABA's name and icon (fromApp); where the app isn't installed, or macOS
// doesn't let it yet, from AppleScript (Script Editor's name and icon, no
// buttons, and a click opens nothing of ABA's). A notification with a
// "Details" button waits, like on Linux, until it's clicked (then the app
// opens on the alert) or gone, a day at most; any other returns at once.
func Show(w Words) {
	body := w.Body
	if w.Reason != "" {
		body += "\n" + w.Reason
	}
	if fromApp(w, body) {
		return
	}
	_, err := osascript([]string{"on run argv", "display notification (item 2 of argv) with title (item 1 of argv)", "end run"}, w.Head, body)
	if err != nil {
		lastToastErr = err.Error()
	}
}

type appNote struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Alert string `json:"alert,omitempty"`
	Sound bool   `json:"sound,omitempty"`
	Wait  bool   `json:"wait,omitempty"`
	// Tag: the notification's identifier (withdraw.go); else the alert's,
	// else a fresh one.
	Tag string `json:"tag,omitempty"`
	// Withdraw: no notification to show; take down the ones with these
	// identifiers instead.
	Withdraw []string `json:"withdraw,omitempty"`
}

// fromApp shows w through ABA.app (aba-app --notify) and reports whether
// it did.
func fromApp(w Words, body string) bool {
	if !AppAvailable() || os.Getenv("ABA_NOTIFY_SCRIPT") == "1" {
		return false
	}
	wait := detailsLabel(w) != ""
	in, err := json.Marshal(appNote{Title: w.Head, Body: body, Alert: w.Alert, Sound: w.Alarm, Wait: wait, Tag: w.Tag})
	if err != nil {
		return false
	}
	cmd := appCommand(paths.InstalledApp(), "--notify")
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	done, err := startKid(cmd)
	if err != nil {
		lastToastErr = err.Error()
		return false
	}
	lines := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			lines <- strings.TrimSpace(sc.Text())
		}
		close(lines)
		cmd.Wait()
		done()
	}()
	select {
	case l, ok := <-lines:
		if !strings.HasPrefix(l, "posted") || !ok {
			// "asking": macOS asks the person now whether ABA may show
			// notifications (the notifier waits for the answer); this one
			// is shown the old way.
			if ok && l != "asking" {
				lastToastErr = "ABA.app: " + l
			}
			return false
		}
	case <-time.After(15 * time.Second):
		lastToastErr = "ABA.app: no answer"
		return false
	}
	if !wait {
		return true
	}
	for l := range lines {
		if l == "open" {
			if _, err := openAlertWindow(&alerts.Alert{ID: w.Alert}); err != nil {
				lastToastErr = err.Error()
			}
		}
	}
	return true
}

// Toast shows a notification with only a title and a body.
func Toast(title, body string) { Show(Words{Style: StyleWarn, Head: title, Body: body, Alarm: true}) }

// messageBox puts a question on the screen, on top of everything, and waits
// for the answer. flags say which buttons and icon (mbYesNo, mbIconError…);
// the answer is idYes, idNo, or anything else for "closed without choosing".
func messageBox(title, text string, flags uint32) int32 {
	buttons, def := `{"OK"}`, `"OK"`
	switch flags & 0xf {
	case mbYesNo:
		buttons, def = `{"No", "Yes"}`, `"Yes"`
	case mbYesNoCancel:
		buttons, def = `{"Cancel", "No", "Yes"}`, `"Yes"`
	}
	icon := "note"
	switch flags & 0xf0 {
	case mbIconError:
		icon = "stop"
	case mbIconWarning:
		icon = "caution"
	}
	out, err := osascript([]string{
		"on run argv",
		"activate",
		"display dialog (item 2 of argv) with title (item 1 of argv) buttons " + buttons + " default button " + def + " with icon " + icon,
		"return button returned of result",
		"end run",
	}, title, text)
	switch {
	case err != nil:
		return 0 // Cancel, or the dialog couldn't be shown
	case out == "Yes":
		return idYes
	case out == "No":
		return idNo
	case out == "OK":
		return 1
	}
	return 0
}

// RunElevated starts aba with args with administrator rights, after macOS
// has asked the person at the screen for an administrator's password (the
// password is the proof a human, not malware, asked for it).
func RunElevated(exe string, args ...string) error {
	_, err := osascript([]string{
		"on run argv",
		`set cmd to ""`,
		"repeat with a in argv",
		`set cmd to cmd & quoted form of a & " "`,
		"end repeat",
		`do shell script cmd with prompt "A Better Antivirus needs an administrator's password to do this." with administrator privileges`,
		"end run",
	}, append([]string{exe}, args...)...)
	return err
}

var lastToastErr string

// vouchLabel names what vouches for a program, in an alert's details.
const vouchLabel = "Signature"

const elevatePrompt = `macOS's own password window, naming A Better Antivirus`

// Note shows a notification that's only news.
func Note(title, body string) { Show(Words{Style: StyleNote, Head: title, Body: body}) }
