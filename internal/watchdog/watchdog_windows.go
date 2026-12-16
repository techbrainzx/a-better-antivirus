package watchdog

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// taskVersion changes whenever the task does (its definition isn't read
// back): it's in the script, which Ensure compares, so an install with an
// older task gets this one. 2: no //B (batch mode hides the message). 3:
// also when the service is stopped (not only ended) or set to start
// differently, so a stop is said within about two minutes;
// it waits out ABA's own Setup or update (at most 5 minutes) first. 4: every
// 2 minutes (Windows 11 doesn't write 7036 for a plain stop by default, so
// the event alone missed `sc stop`), saying a stop once and again each hour
// it stays off; and busy() can reach WMI (its moniker's backslashes were
// read as escapes, so it never saw an update).
const taskVersion = 4

// ScriptName is the check's script, next to ABA's programs (Program Files:
// only administrators can change it; anyone can read it).
const ScriptName = "famcheck.js"

func scriptFile() string { return filepath.Join(paths.InstallDir(), ScriptName) }

func system32(exe string) string {
	return filepath.Join(sysenv.Machine().Defaults().SystemRoot, "System32", exe)
}

// jsString is s as a JScript string literal.
func jsString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "")
	return `"` + r.Replace(s) + `"`
}

// script is the check: Windows Script Host (JScript), run as the person.
// It asks Windows (WMI, which anyone may) about the service, and shows a
// message if it isn't running: twice, 90 seconds apart, so an update's
// moment of downtime says nothing.
func script() string {
	return `// A Better Antivirus: the "ABA isn't running" check.
// Task Scheduler runs this as you (no administrator rights) when you sign
// in, every 2 minutes, and when ABA's service stops or is set to start
// differently, with Windows' own script host, so it works even if ABA's
// programs are gone. It only reads the service's state and shows a message
// (once per stop, again each hour it stays off): it changes nothing but its
// own note that it said so, in your own temporary folder.
// Made by ABA's setup; ` + "`aba uninstall`" + ` removes it. (Task version ` + fmt.Sprint(taskVersion) + `.)
var SERVICE = ` + jsString(paths.ServiceName) + `;
var NAME = ` + jsString(paths.ServiceDisplayName) + `;
var PROGRAM = ` + jsString(paths.InstalledService()) + `;

function problem() {
	try {
		var wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2");
		var found = new Enumerator(wmi.ExecQuery("SELECT State, StartMode FROM Win32_Service WHERE Name='" + SERVICE + "'"));
		if (found.atEnd()) return "isn't installed any more";
		var svc = found.item();
		if (!new ActiveXObject("Scripting.FileSystemObject").FileExists(PROGRAM))
			return "can't run: its program is gone (" + PROGRAM + "). Another antivirus may have quarantined it";
		if (svc.StartMode == "Disabled") return "is switched off";
		if (svc.State != "Running") return "isn't running (" + String(svc.State).toLowerCase() + ")";
		return "";
	} catch (e) {
		return ""; // can't tell: say nothing rather than something wrong
	}
}

// ABA's own Setup or update at work (it stops the service for a moment,
// longer on a slow PC): Name is readable for every process.
function busy() {
	try {
		var wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2");
		return !new Enumerator(wmi.ExecQuery("SELECT Name FROM Win32_Process WHERE Name='aba.exe' OR Name LIKE 'ABA-Setup%'")).atEnd();
	} catch (e) {
		return false;
	}
}

var fso = new ActiveXObject("Scripting.FileSystemObject");
var SAID = "";
try { SAID = fso.GetSpecialFolder(2).Path + "\\aba-check-said"; } catch (e) {}
var p = problem();
if (!p) {
	try { if (SAID && fso.FileExists(SAID)) fso.DeleteFile(SAID); } catch (e) {}
	WScript.Quit(0);
}
// Said already for this stop, within the hour: once is enough.
try {
	if (SAID && fso.FileExists(SAID) && new Date() - new Date(fso.GetFile(SAID).DateLastModified) < 3600000) WScript.Quit(0);
} catch (e) {}
if (p) {
	WScript.Sleep(` + fmt.Sprint(recheck*1000) + `);
	p = problem();
}
// At most 5 minutes in all, whatever runs: ABA off longer is said.
for (var i = 0; p && i < 7 && busy(); i++) {
	WScript.Sleep(30000);
	p = problem();
}
// (Taken away meanwhile by uninstalling: nothing to say.)
if (p && !fso.FileExists(WScript.ScriptFullName)) p = "";
if (p) {
	try { if (SAID) fso.CreateTextFile(SAID, true).Close(); } catch (e) {}
	new ActiveXObject("WScript.Shell").Popup(` + jsString(Message) + ` + "\n\n" +
		"Its background service (" + NAME + ") " + p + ".\n\n" +
		"If you didn't do this on purpose, run ABA Setup again: it repairs ABA and keeps your settings. " +
		"If you can't, ask whoever looks after this PC.\n\n" +
		"(This message comes from Windows' Task Scheduler, task \"" + ` + jsString(Name) + ` + "\": it checks ABA every 2 minutes and says a stop once, again each hour it lasts.)",
		0, "A Better Antivirus", 48 + 4096);
}
`
}

// taskXML is the task: for everyone in Users (each in their own session,
// with their own rights), at sign-in (after 3 minutes, when the service has
// long started), every 2 minutes, and when the service stops, ends or is set to
// start differently (events 7031, 7034, 7036, 7040).
func taskXML() string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	query := `<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034 or EventID=7036 or EventID=7040)]] and *[EventData[Data[@Name='param1']='` + paths.ServiceDisplayName + `']]</Select></Query></QueryList>`
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>A Better Antivirus</Author>
    <Description>` + esc.Replace("Tells you when A Better Antivirus (its service, "+paths.ServiceDisplayName+") isn't running. Runs Windows' own script host as you, at sign-in, every 2 minutes and when the service stops; it changes nothing. Made by ABA's setup; `aba uninstall` removes it.") + `</Description>
    <URI>\` + esc.Replace(Name) + `</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT3M</Delay>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT2M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>` + esc.Replace(query) + `</Subscription>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Users">
      <GroupId>S-1-5-32-545</GroupId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT23H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Users">
    <Exec>
      <Command>` + esc.Replace(system32("wscript.exe")) + `</Command>
      <Arguments>` + esc.Replace(taskArguments()) + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

// taskArguments are the script host's: not //B, which would hide the
// message (batch mode suppresses Popup too, found in the test).
func taskArguments() string { return `//NoLogo //E:jscript "` + scriptFile() + `"` }

// utf16File is s as a UTF-16 file with its byte order mark: what schtasks
// reads a task from.
func utf16File(s string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0xFF, 0xFE})
	for _, u := range utf16.Encode([]rune(s)) {
		binary.Write(&b, binary.LittleEndian, u)
	}
	return b.Bytes()
}

func schtasks(args ...string) (string, error) {
	out, err := exec.Command(system32("schtasks.exe"), args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("schtasks %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func install() (string, error) {
	if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
		return "", err
	}
	if err := writeIfChanged(scriptFile(), []byte(script())); err != nil {
		return "", err
	}
	// The task's definition goes through a file in the data folder (only
	// administrators can reach it), gone again once the task is made.
	tmp := filepath.Join(paths.DataDir(), "watchdog-task.xml")
	if err := os.MkdirAll(paths.DataDir(), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(tmp, utf16File(taskXML()), 0o600); err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	if _, err := schtasks("/Create", "/TN", Name, "/XML", tmp, "/F"); err != nil {
		return "", err
	}
	return "Task Scheduler checks ABA at sign-in and every hour, and says if it isn't running", nil
}

func writeIfChanged(p string, b []byte) error {
	if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, b) {
		return nil
	}
	tmp := p + ".new"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func remove() error {
	_, err := schtasks("/Delete", "/TN", Name, "/F")
	if err != nil && !taskExists() {
		err = nil // it wasn't there
	}
	os.Remove(scriptFile())
	return err
}

func taskExists() bool {
	_, err := schtasks("/Query", "/TN", Name)
	return err == nil
}

func status() (bool, string) {
	if _, err := os.Stat(scriptFile()); err != nil {
		return false, "its script is missing (" + scriptFile() + ")"
	}
	out, err := schtasks("/Query", "/TN", Name, "/XML")
	if err != nil {
		return false, "its task is missing from Task Scheduler (\"" + Name + "\")"
	}
	if taskSwitchedOff(out) {
		return false, "its task was switched off in Task Scheduler (\"" + Name + "\")"
	}
	return true, "Task Scheduler checks ABA at sign-in and every hour (task \"" + Name + "\")"
}

// current reports whether the script on disk is this version's.
func current() bool {
	b, err := os.ReadFile(scriptFile())
	return err == nil && string(b) == script()
}
