package service

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Test beta.19: conhost.exe (pid 11068) stayed frozen for half an hour after
// the console programs of its catch were ended, through every later "Not
// mine" and "aba kill". A frozen console host whose console program has
// exited is let go (it then closes by itself); one whose program runs on,
// one that's gone itself, and anything else stay as they are.
func TestLonelyConsoleHostsAreLetGo(t *testing.T) {
	frozen := []config.FrozenProcess{
		{PID: 11068, CreateTime: 1, Image: `C:\Windows\System32\conhost.exe`, AlertID: "e99c"},
		{PID: 5000, CreateTime: 2, Image: `C:\Windows\System32\CONHOST.EXE`, AlertID: "e99c"},
		{PID: 6000, CreateTime: 3, Image: `C:\Windows\System32\conhost.exe`, AlertID: "e99c"},
		{PID: 6492, CreateTime: 4, Image: `C:\Users\bob\Downloads\photo-sync1.exe`, AlertID: "e99c"},
	}
	alive := func(pid uint32, _ int64) bool { return pid != 6000 }
	ownerGone := func(pid uint32) bool { return pid == 11068 || pid == 6000 || pid == 6492 }
	keep, lonely := lonelyConsoles(frozen, alive, ownerGone)
	if len(lonely) != 1 || lonely[0].PID != 11068 {
		t.Fatalf("let go of %+v", lonely)
	}
	if len(keep) != 3 {
		t.Fatalf("kept %+v", keep)
	}
	if consoleHost(`C:\Users\bob\Downloads\conhost-helper.exe`) {
		t.Fatal("another program taken for a console host")
	}
}
