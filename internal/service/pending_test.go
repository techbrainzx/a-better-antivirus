package service

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A service that stopped while it held something frozen before its verdict
// lets it go when it starts again: only the very process (a pid used again,
// with another creation time, is left alone), and never one an alert holds.
func TestLetGoPending(t *testing.T) {
	pending := []config.FrozenProcess{
		{PID: 10, CreateTime: 100, Image: "Discord.exe"}, // still frozen, no alert: let go
		{PID: 11, CreateTime: 200},                       // gone
		{PID: 12, CreateTime: 300},                       // pid used again by another process
		{PID: 13, CreateTime: 400},                       // an alert holds it (reached its verdict)
	}
	frozen := []config.FrozenProcess{{PID: 13, CreateTime: 400, AlertID: "a"}}
	alive := func(pid uint32, ct int64) bool {
		switch pid {
		case 10:
			return ct == 100
		case 12:
			return ct == 999
		case 13:
			return true
		}
		return false
	}
	got := letGo(pending, frozen, alive)
	if len(got) != 1 || got[0].PID != 10 {
		t.Fatalf("let go of %+v", got)
	}
}
