package watchdog

import (
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// label is the check's launchd agent: one for every person who logs in at
// the screen, from /Library/LaunchAgents (only root can change it).
const label = paths.BundleID + ".check"

func agentFile() string { return "/Library/LaunchAgents/" + label + ".plist" }

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// script: launchd says whether the service runs (anyone may ask it about a
// system daemon); the message is an alert from osascript.
func script() string {
	return checkScript(`/bin/launchctl print system/`+svcctl.Label+` 2>/dev/null | /usr/bin/grep -q "state = running"`,
		`/usr/bin/osascript -e 'on run argv' -e 'display alert (item 1 of argv) message (item 2 of argv) as critical' -e 'end run' "`+Message+`" "$msg"`,
		agentFile())
}

// signedIn are the user IDs with processes (the people logged in now, at
// the screen or not): the GUI domains the agent may be loaded in.
func signedIn() []string {
	out, _ := exec.Command("/bin/ps", "-axo", "uid=").Output()
	seen := map[string]bool{}
	var ids []string
	for _, f := range strings.Fields(string(out)) {
		if n, err := strconv.Atoi(f); err == nil && n >= 500 && !seen[f] {
			seen[f] = true
			ids = append(ids, f)
		}
	}
	return ids
}

// shell is the agent's program: /bin/sh through a link named "ABA"
// (paths.CheckLink), how Login Items names it, once install made the link.
func shell() string {
	if t, err := os.Readlink(paths.CheckLink()); err == nil && t == "/bin/sh" {
		return paths.CheckLink()
	}
	return "/bin/sh"
}

func agentText() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlEscape(shell()) + `</string>
		<string>-c</string>
		<string>` + xmlEscape(script()) + `</string>
	</array>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>RunAtLoad</key>
	<true/>
	<key>StartInterval</key>
	<integer>120</integer>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
`
}

func install() (string, error) {
	os.Remove(paths.OldCheckLink())
	// Open to everyone (the agent runs as each person), whatever the
	// service's umask made of it.
	if os.MkdirAll(paths.CheckLinkDir(), 0o755) == nil && os.Chmod(paths.CheckLinkDir(), 0o755) == nil {
		paths.PlaceLink(paths.CheckLink(), "/bin/sh")
	}
	if err := writeIfChanged(agentFile(), []byte(agentText()), 0o644); err != nil {
		return "", err
	}
	// For whoever is at the screen now (everyone else: at their next login).
	if uid, ok := svcctl.ConsoleUser(); ok && uid != 0 {
		domain := "gui/" + strconv.FormatUint(uint64(uid), 10)
		exec.Command("/bin/launchctl", "bootout", domain+"/"+label).Run()
		exec.Command("/bin/launchctl", "bootstrap", domain, agentFile()).Run()
	}
	return "launchd checks ABA at login and every 2 minutes, and says if it isn't running", nil
}

func remove() error {
	// Out of every logged-in person's session, not only the one at the screen.
	for _, uid := range signedIn() {
		exec.Command("/bin/launchctl", "bootout", "gui/"+uid+"/"+label).Run()
	}
	err := os.Remove(agentFile())
	if os.IsNotExist(err) {
		err = nil
	}
	os.Remove(paths.CheckLink())
	os.Remove(paths.CheckLinkDir())
	os.Remove(paths.OldCheckLink())
	return err
}

func status() (bool, string) {
	if _, err := os.Stat(agentFile()); err != nil {
		return false, "its launchd agent is missing (" + agentFile() + ")"
	}
	return true, "launchd checks ABA at login and every 2 minutes (" + label + ")"
}

func current() bool {
	b, err := os.ReadFile(agentFile())
	return err == nil && string(b) == agentText()
}
