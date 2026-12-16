package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

type destinationOps struct {
	Ops
	ct           int64
	cmd          string
	known, reuse bool
	calls        int
}

func (o *destinationOps) CreateTime(uint32) int64   { return o.ct }
func (o *destinationOps) CommandLine(uint32) string { return o.cmd }
func (o *destinationOps) BackupDest(_ uint32, ct int64, cmd string) (config.BackupDest, bool) {
	o.calls++
	if o.reuse {
		o.ct++
	}
	return config.BackupDest{Kind: config.DestSSH, ID: "192.0.2.7:22"}, o.known && ct == o.ct && cmd == o.cmd
}
func TestBackupDestinationRequiresCurrentProcess(t *testing.T) {
	o := &destinationOps{ct: 7, cmd: "rsync -a /home/sam nas:backup"}
	e := &Engine{Ops: o}
	c := &classify.Classifier{DestNow: e.destNow()}
	if d := e.captureDestination(c, 8, 7, o.cmd, false); d == nil || d.Valid() {
		t.Fatal("inconclusive observation can grant future trust")
	}
	o.known = true
	if d := e.captureDestination(c, 8, 7, o.cmd, false); d == nil || !d.Valid() {
		t.Fatal("fresh observation ignored")
	}
	for _, cmd := range []string{"", o.cmd + " --other"} {
		if d := e.captureDestination(c, 8, 7, cmd, false); d == nil || d.Valid() {
			t.Fatal("changed or missing command")
		}
	}
	if d := e.captureDestination(c, 8, 7, o.cmd, true); d == nil || d.Valid() || o.calls != 2 {
		t.Fatal("queried exited PID", o.calls)
	}
	o.reuse = true
	if d := e.captureDestination(c, 8, 7, o.cmd, false); d == nil || d.Valid() {
		t.Fatal("reused PID")
	}
}

// A trusted backup's later reads can be judged after it has ended (a short
// tar). Where it was sending is then what was verified while that same run
// went on, for the command seen then; nothing is looked up by its PID.
func TestBackupDestinationOfARunThatHasEnded(t *testing.T) {
	o := &destinationOps{ct: 7, cmd: "tar cf /home/sam/backup.tar /home/sam/.ssh/id_rsa", known: true}
	e := &Engine{Ops: o}
	c := &classify.Classifier{DestNow: e.destNow()}
	if _, ok := c.DestNow(8, o.cmd); !ok {
		t.Fatal("not verified while it ran")
	}
	calls := o.calls
	if d, ok := e.exitedView(c, 8, 7).ExitedDest(o.cmd); !ok || d.ID != "192.0.2.7:22" || o.calls != calls {
		t.Fatalf("the ended run lost where it was sending (%v %+v), or its PID was looked up again (%d calls)", ok, d, o.calls-calls)
	}
	if _, ok := e.exitedView(c, 8, 7).ExitedDest(o.cmd + " /etc"); ok {
		t.Fatal("another command took the run's destination")
	}
	if _, ok := e.exitedView(c, 8, 9).ExitedDest(o.cmd); ok {
		t.Fatal("another run with the same number took it")
	}
	if _, ok := e.exitedView(c, 11, 7).ExitedDest(o.cmd); ok || o.calls != calls {
		t.Fatal("a run never verified while it ran counts as verified")
	}
}
