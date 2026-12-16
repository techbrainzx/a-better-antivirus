package watchdog

import (
	"os"
	"os/exec"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The stop check (package offwatch) is a launchd daemon: root's launchd
// runs `aba stop-check` when the Mac starts and every minute, so it may
// read the service state. It runs ABA's program through its link named
// "ABA" (how Login Items names it), once install made the link.
const stopCheckLabel = paths.BundleID + ".stopcheck"

func stopCheckFile() string { return "/Library/LaunchDaemons/" + stopCheckLabel + ".plist" }

func stopCheckProgram() string {
	if t, err := os.Readlink(paths.ServiceLink()); err == nil && t == paths.InstalledService() {
		return paths.ServiceLink()
	}
	return paths.InstalledService()
}

func stopCheckText() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + stopCheckLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlEscape(stopCheckProgram()) + `</string>
		<string>stop-check</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StartInterval</key>
	<integer>60</integer>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
`
}

func installStopCheck() error {
	// (Switched off with `launchctl disable`: on again, or it can't be
	// loaded.)
	exec.Command("/bin/launchctl", "enable", "system/"+stopCheckLabel).Run()
	if b, err := os.ReadFile(stopCheckFile()); err == nil && string(b) == stopCheckText() {
		exec.Command("/bin/launchctl", "bootstrap", "system", stopCheckFile()).Run() // loaded already: an error, nothing else
		return nil
	}
	if err := writeIfChanged(stopCheckFile(), []byte(stopCheckText()), 0o644); err != nil {
		return err
	}
	exec.Command("/bin/launchctl", "bootout", "system/"+stopCheckLabel).Run()
	return exec.Command("/bin/launchctl", "bootstrap", "system", stopCheckFile()).Run()
}

func removeStopCheck() error {
	exec.Command("/bin/launchctl", "bootout", "system/"+stopCheckLabel).Run()
	err := os.Remove(stopCheckFile())
	if os.IsNotExist(err) {
		err = nil
	}
	return err
}

func stopCheckStatus() (bool, string) {
	if !stopCheckThere() {
		return false, "the stop check's launchd daemon is missing (" + stopCheckFile() + ")"
	}
	// (Its file there, but taken out of launchd: `launchctl bootout`, or
	// `launchctl disable`, which keeps it out.)
	if exec.Command("/bin/launchctl", "print", "system/"+stopCheckLabel).Run() != nil {
		return false, "the stop check's launchd daemon was switched off (" + stopCheckLabel + ")"
	}
	return true, ""
}

// stopCheckThere: its file is there (the cheap look: watchdog.Quick).
func stopCheckThere() bool {
	_, err := os.Stat(stopCheckFile())
	return err == nil
}

func stopCheckCurrent() bool {
	b, err := os.ReadFile(stopCheckFile())
	return err == nil && string(b) == stopCheckText()
}
