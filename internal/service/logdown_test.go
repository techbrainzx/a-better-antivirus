package service

import (
	"testing"
	"time"
)

// What a command line does to Windows' Event Log (eventlog_windows.go names
// the program that stopped or cleared it by this).
func TestLogCommand(t *testing.T) {
	for _, c := range []struct{ image, cmd, want string }{
		{`C:\Windows\System32\sc.exe`, `sc stop eventlog`, "stop"},
		{`C:\Windows\System32\sc.exe`, `"C:\Windows\system32\sc.exe" stop EventLog`, "stop"},
		{`C:\Windows\System32\sc.exe`, `sc config eventlog start= disabled`, "stop"},
		{`C:\Windows\System32\net.exe`, `net  stop  eventlog /y`, "stop"},
		{`C:\Windows\System32\net1.exe`, `C:\Windows\system32\net1 stop eventlog /y`, "stop"},
		{`C:\Windows\System32\taskkill.exe`, `taskkill /f /fi "SERVICES eq eventlog"`, "stop"},
		{`powershell.exe`, `powershell -c Stop-Service -Name EventLog -Force`, "stop"},
		{`C:\Windows\System32\wevtutil.exe`, `wevtutil cl Security`, "clear"},
		{`C:\Windows\System32\wevtutil.exe`, `wevtutil.exe clear-log System`, "clear"},
		{`powershell.exe`, `powershell Clear-EventLog -LogName Security`, "clear"},
		// Nothing to it.
		{`C:\Windows\System32\sc.exe`, `sc query eventlog`, ""},
		{`C:\Windows\System32\sc.exe`, `sc stop spooler`, ""},
		{`C:\Windows\System32\net.exe`, `net start eventlog`, ""},
		{`C:\Windows\System32\wevtutil.exe`, `wevtutil qe Security /c:5`, ""},
		{`C:\Users\bob\Downloads\tool.exe`, `tool.exe sc stop eventlog`, ""},
	} {
		if got := logCommand(c.image, c.cmd); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.image, c.cmd, got, c.want)
		}
	}
}

// Down once per outage; back clears it.
func TestLogDown(t *testing.T) {
	var d logDown
	at := time.Now()
	if !d.set("Windows' Event Log is stopped", at) || d.set("again", at.Add(time.Second)) {
		t.Fatal("want the first set only to be first")
	}
	if since, what := d.get(); !since.Equal(at) || what != "Windows' Event Log is stopped" {
		t.Fatalf("get: %v %q", since, what)
	}
	if since, _ := d.clear(); !since.Equal(at) {
		t.Fatalf("clear: %v", since)
	}
	if since, _ := d.get(); !since.IsZero() {
		t.Fatal("still down")
	}
	if !d.set("again", at) {
		t.Fatal("a new outage is first again")
	}
}
