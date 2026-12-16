package engine

import (
	"slices"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

type backupRecordOps struct {
	Ops
	ct            int64
	hosts         []string
	valid, reused bool
}

func (o *backupRecordOps) CreateTime(uint32) int64 { return o.ct }
func (o *backupRecordOps) SentHosts(_ uint32, start int64) ([]string, bool) {
	if start != o.ct {
		return nil, false
	}
	if o.reused {
		o.ct++
	}
	return o.hosts, o.valid
}

func TestFrozenBackupPinsOnlyPositiveEvidence(t *testing.T) {
	o := &backupRecordOps{ct: 9, valid: true}
	e := &Engine{Ops: o}
	p := &alerts.Process{PID: 70, CreateTime: 9, Image: "rclone"}
	if h := e.frozenBackupHosts(p); h != nil {
		t.Fatalf("nothing seen yet: %v", h)
	}
	o.hosts = []string{"backup.example"}
	if h := e.frozenBackupHosts(p); !slices.Equal(h, o.hosts) {
		t.Fatalf("missed observed destination: %v", h)
	}
	o.valid = false
	if h := e.frozenBackupHosts(p); h != nil {
		t.Fatal("trusted incomplete evidence")
	}
	o.valid, o.reused = true, true
	if h := e.frozenBackupHosts(p); h != nil {
		t.Fatal("reused PID")
	}
}

func TestExitedFlatpakScriptRequiresRecordedIdentity(t *testing.T) {
	const py = "/usr/bin/python3.13"
	const borg = "/home/sam/.local/share/flatpak/app/org.example.Backup/x86_64/stable/abc/files/bin/borg"
	e := &Engine{}
	e.seenR.m = map[uint32]seenReader{42: {image: py, ct: 123, deployedScript: borg}}
	cls := &classify.Classifier{ScriptOf: func(uint32, string) string {
		t.Fatal("looked up a PID after exit")
		return ""
	}}
	if got := e.exitedView(cls, 42, 123).ScriptOf(42, py); got != borg {
		t.Fatalf("lost deployment: %q", got)
	}
	if got := e.exitedView(cls, 42, 124).ScriptOf(42, py); got != "" {
		t.Fatalf("reused PID: %q", got)
	}
	if got := e.exitedView(cls, 42, 123).ScriptOf(42, "/usr/local/bin/python3.13"); got != "" {
		t.Fatalf("different interpreter: %q", got)
	}
}
