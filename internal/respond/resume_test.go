package respond

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func init() {
	if os.Getenv("ABA_RESUME_TEST_SLEEP") != "" {
		time.Sleep(30 * time.Second) // (the process Resume lets go of)
		os.Exit(0)
	}
}

// It's mine (Resume) lets go of exactly what's on record under its alert,
// a fallback alert's too (the engine's fallback.go records what was frozen
// before the error under it): a real process, still running.
func TestResumeLetsGoOfItsAlertsOnly(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), "ABA_RESUME_TEST_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Skip("can't start a process here: " + err.Error())
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := uint32(cmd.Process.Pid)
	ct, err := procinfo.CreateTime(pid)
	if err != nil || ct == 0 {
		t.Skipf("its start time: %v", err)
	}
	rec := []config.FrozenProcess{
		{PID: pid, CreateTime: ct, Image: os.Args[0], AlertID: "fallback-1"},
		{PID: 999999, CreateTime: 1, Image: "other", AlertID: "other-2"},
	}
	rep := &Report{}
	keep := resumeWhere(rec, "fallback-1", rep)
	if len(keep) != 1 || keep[0].AlertID != "other-2" {
		t.Fatalf("kept %+v", keep)
	}
	if len(rep.Lines) != 1 || len(rep.Errors) != 0 {
		t.Fatalf("report %+v", rep)
	}
}
