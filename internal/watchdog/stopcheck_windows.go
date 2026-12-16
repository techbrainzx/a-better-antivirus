package watchdog

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// StopCheckName is the stop check's task (see package offwatch): run as
// SYSTEM, so it may read the service state in the data folder.
const StopCheckName = "File Access Monitor stop check"

// stopCheckVersion changes whenever the task does: it's in the task's
// description, which stopCheckCurrent compares.
const stopCheckVersion = 2

// stopCheckXML: every 2 minutes, from whenever the task is made, through
// restarts (the same beat as Linux's timer and macOS's job); when the
// computer starts (after 6 minutes, when the service has long started); and,
// sooner, whenever Windows notes the service ending or being set to start
// differently. It runs ABA's own program (`aba stop-check`), which looks,
// decides and says nothing on screen, in well under a second.
//
// The 2-minute beat is what catches a plain stop: Windows 11 doesn't write
// event 7036 ("entered the stopped state") by default, so the event trigger
// below hears about a crash (7031, 7034) or a changed start type (7040), and
// never about `sc stop` or a service removed. Version 1 had an hourly beat
// and leaned on 7036.
func stopCheckXML() string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	query := `<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034 or EventID=7036 or EventID=7040)]] and *[EventData[Data[@Name='param1']='` + paths.ServiceDisplayName + `']]</Select></Query></QueryList>`
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>A Better Antivirus</Author>
    <Description>` + esc.Replace(stopCheckDescription()) + `</Description>
    <URI>\` + esc.Replace(StopCheckName) + `</URI>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT6M</Delay>
    </BootTrigger>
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
    <Principal id="System">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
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
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>` + esc.Replace(paths.InstalledService()) + `</Command>
      <Arguments>stop-check</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

func stopCheckDescription() string {
	return "Records when A Better Antivirus (its service, " + paths.ServiceDisplayName +
		") was stopped. Runs ABA's own program as SYSTEM every 2 minutes, when the computer starts and when the service ends; it changes nothing. Made by ABA's setup; `aba uninstall` removes it. (Version " + strconv.Itoa(stopCheckVersion) + ".)"
}

func installStopCheck() error {
	tmp := filepath.Join(paths.DataDir(), "stopcheck-task.xml")
	if err := os.MkdirAll(paths.DataDir(), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, utf16File(stopCheckXML()), 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	_, err := schtasks("/Create", "/TN", StopCheckName, "/XML", tmp, "/F")
	return err
}

func removeStopCheck() error {
	_, err := schtasks("/Delete", "/TN", StopCheckName, "/F")
	if err != nil {
		if _, qerr := schtasks("/Query", "/TN", StopCheckName); qerr != nil {
			return nil // it wasn't there
		}
	}
	return err
}

func stopCheckStatus() (bool, string) {
	out, err := schtasks("/Query", "/TN", StopCheckName, "/XML")
	if err != nil {
		return false, "the stop check's task is missing from Task Scheduler (\"" + StopCheckName + "\")"
	}
	if taskSwitchedOff(out) {
		return false, "the stop check's task was switched off in Task Scheduler (\"" + StopCheckName + "\")"
	}
	return true, ""
}

// taskSwitchedOff: a task's definition (schtasks /Query /XML) says the task
// itself is switched off (its Settings' Enabled; each trigger has one of
// its own, which this isn't about).
func taskSwitchedOff(xml string) bool {
	i, j := strings.Index(xml, "<Settings>"), strings.Index(xml, "</Settings>")
	if i < 0 || j < i {
		return false
	}
	return strings.Contains(xml[i:j], "<Enabled>false</Enabled>")
}

// stopCheckCurrent: the task is this version's (its description says).
func stopCheckCurrent() bool {
	out, err := schtasks("/Query", "/TN", StopCheckName, "/XML")
	return err == nil && strings.Contains(out, "(Version "+strconv.Itoa(stopCheckVersion)+".)")
}
