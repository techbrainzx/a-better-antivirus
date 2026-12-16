package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// selfFileOps: a byte copy of ABA's program (Ops.IsSelf says so by its
// file) at img.
type selfFileOps struct {
	*realOps
	img string
}

func (s selfFileOps) IsSelf(img string) bool { return img == s.img }

// Re-check 2 (V03): any byte copy of ABA's program, anywhere, read your
// passwords and keys unjudged. ABA is the running service and what it
// registered (own.go), never a file.
func TestACopyOfABAsFileIsJudgedOnRealData(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	img := realUser().Profile + "/.cache/x/aba"
	e.Ops = selfFileOps{ops, img}
	const pid = 777002
	ops.images[pid] = img
	st, _ := chromeStore(t)
	e.HandleRealRead(readOf(st, pid, img, time.Now()))
	if !ops.frozen(pid) {
		t.Fatalf("a copy of ABA's file reading Chrome: frozen=false, alerts %s", alertWords(ops.alerts()))
	}
}

// The update hand-over: the verified new version the service started and
// registered is ABA while it runs, whatever it touches before the old
// service stops; the same file started by anyone else is not.
func TestUpdateHandOverIsQuiet(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	img := realUser().Profile + "/.cache/aba-update/aba"
	e.Ops = selfFileOps{ops, img}
	const handOver, other = 777010, 777011
	ops.images[handOver], ops.images[other] = img, img
	e.RegisterOwn(handOver, ops.CreateTime(handOver))
	st, _ := chromeStore(t)
	e.HandleRealRead(readOf(st, handOver, img, time.Now()))
	if ops.frozen(handOver) || len(ops.alerts()) != 0 {
		t.Fatalf("the registered hand-over: frozen=%v, alerts %s", ops.frozen(handOver), alertWords(ops.alerts()))
	}
	e.HandleRealRead(readOf(st, other, img, time.Now()))
	if !ops.frozen(other) {
		t.Fatalf("the same file, not registered: not frozen (%s)", alertWords(ops.alerts()))
	}
	// A process number reused by another program isn't ABA's.
	if e.isOwn(handOver, ops.CreateTime(handOver)+1) {
		t.Fatal("a reused process number is ABA's")
	}
}

// Round 4: the last places that spared a file because it matched ABA's
// (a console's starter, a gone starter, a program a run you answered
// started, a remote tool's process) go by ABA's process instead: a copy of
// ABA's file nobody registered is a stranger there like any; the
// registered process is not.
func TestTheLastFileMatchesGoByProcess(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	img := realUser().Profile + "/.cache/x/aba"
	e.Ops = selfFileOps{ops, img}
	const copyPID, ownPID = 777020, 777021
	ops.images[copyPID], ops.images[ownPID] = img, img
	e.RegisterOwn(ownPID, ops.CreateTime(ownPID))
	cls := e.classifier
	copyAnc := procinfo.Ancestor{PID: copyPID, Image: img, CreateTime: ops.CreateTime(copyPID)}
	ownAnc := procinfo.Ancestor{PID: ownPID, Image: img, CreateTime: ops.CreateTime(ownPID)}
	if !cls.UserWritable(img) {
		t.Skip("the test folder isn't one you can write to here")
	}
	if !e.stranger(cls, copyAnc) || e.stranger(cls, ownAnc) {
		t.Errorf("stranger: copy %v, ABA's own %v", e.stranger(cls, copyAnc), e.stranger(cls, ownAnc))
	}
	rk := strikeKey{1, 1}
	if !e.joinedRun(cls, rk, "/usr/bin/make", img, copyPID, copyAnc.CreateTime) || e.joinedRun(cls, rk, "/usr/bin/make", img, ownPID, ownAnc.CreateTime) {
		t.Errorf("joinedRun: copy %v, ABA's own %v", e.joinedRun(cls, rk, "/usr/bin/make", img, copyPID, copyAnc.CreateTime),
			e.joinedRun(cls, rk, "/usr/bin/make", img, ownPID, ownAnc.CreateTime))
	}
	if e.goneButPartOfIt(cls, ownAnc) {
		t.Errorf("goneButPartOfIt: ABA's own process is part of it")
	}
	if !e.ownPID(ownPID) || e.ownPID(copyPID) {
		t.Errorf("ownPID (the remote tool's spare): own %v, copy %v", e.ownPID(ownPID), e.ownPID(copyPID))
	}
}

// Re-check 4: a copy of ABA's program in your folders was never cut off
// from the network, nor blamed as the starter that had exited, by its
// content alone. Only the file the running ABA runs is spared, by path.
func TestACopyOfABAsFileIsNoSelfFile(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	copyImg := realUser().Profile + "/.cache/x/aba"
	installed := "/usr/local/bin/aba"
	e.Ops = selfFileOps{ops, copyImg}
	old := selfExe
	defer func() { selfExe = old }()
	selfExe = func() string { return installed }
	if e.selfFile(copyImg) {
		t.Errorf("a copy of ABA's file in your folders counts as ABA's own file")
	}
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	if !e.ownFile(cls, copyImg, ops.Verify(copyImg)) && cls.UserWritable(copyImg) {
		t.Errorf("a copy of ABA's file is not its own file for counting what it left running")
	}
	e.Ops = selfFileOps{ops, installed}
	if !e.selfFile(installed) {
		t.Errorf("the file ABA runs is not its own")
	}
	e.Ops = selfFileOps{ops, ""}
	if e.selfFile(installed) {
		t.Errorf("a file with other content at ABA's path counts as ABA's own")
	}
}
