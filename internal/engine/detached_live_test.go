package engine

import (
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// kernOps is detOps on a system whose record of process starts could hold
// made-up starts (Windows): what the kernel's own starts say each process
// made comes from kernel (nil: the kernel's starts aren't read).
type kernOps struct {
	*detOps
	kernel map[uint32][]Offspring
}

func (k *kernOps) KernelOffspring(pid uint32, createTime int64) ([]Offspring, bool) {
	if k.kernel == nil {
		return nil, false
	}
	return k.kernel[pid], true
}

func kernEngine() (*Engine, *kernOps) {
	_, d := detEngine()
	k := &kernOps{detOps: d}
	e := New(k, 1)
	e.classifier = &classify.Classifier{}
	return e, k
}

// shellImage and workerImage: a shell the person uses, and a program in
// their own folders, on this system.
func shellImage() string {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	return "/bin/bash"
}

func workerImage() string {
	if runtime.GOOS == "windows" {
		return `C:\Users\bob\AppData\Local\Temp\w.exe`
	}
	return "/home/bob/.cache/w"
}

// The record's start reports say the caught program (500) started the
// person's own shell (600: a report written for it before it existed) and a
// hidden shell (601): only the kernel's own starts are acted on. It says
// 500 made 601 (given another parent on purpose), 700, and 720 through a
// process that exited (710): those are frozen. 600 is named on the catch as
// not confirmed, and left alone.
func TestDetachedOnlyWhatTheKernelSaysIsFrozen(t *testing.T) {
	e, ops := kernEngine()
	now := time.Now()
	sh := shellImage()
	ops.run(500, 5000, workerImage())
	ops.run(600, 6000, sh)
	ops.run(601, 6010, sh)
	ops.run(700, 7000, sh)
	ops.run(720, 7200, sh)
	at := now.Add(-time.Minute)
	ops.offspring[500] = []Offspring{
		{PID: 600, PPID: 500, Image: sh, Started: at, CreateTime: 6000, Depth: 1},
		{PID: 601, PPID: 500, NamedPPID: 400, Image: sh, Started: at, CreateTime: 6010, Depth: 1},
	}
	ops.kernel = map[uint32][]Offspring{500: {
		{PID: 601, PPID: 500, Started: at, CreateTime: 6010, Depth: 1},
		{PID: 700, PPID: 500, Started: at, CreateTime: 7000, Depth: 1},
		{PID: 710, PPID: 500, Started: at, Exited: true, Depth: 1},
		{PID: 720, PPID: 710, Started: at, CreateTime: 7200, Depth: 2},
	}}
	res := e.freezeDetached([]detachedRoot{{500, 5000}}, []uint32{500}, now, freezeAll)
	if !samePIDList(res.frozen, []uint32{601, 700, 720}) {
		t.Fatalf("frozen %v, want 601, 700 and 720", res.frozen)
	}
	if res.info == nil || len(res.info.Unconfirmed) != 1 || res.info.Unconfirmed[0].PID != 600 || res.info.Unchecked {
		t.Fatalf("not confirmed: %+v", res.info)
	}
}

// Where the kernel's own starts can't be read, nothing outside the caught
// program's tree is frozen on the record's word: it's named, as not
// confirmed.
func TestDetachedNoKernelWordFreezesNothing(t *testing.T) {
	e, ops := kernEngine()
	now := time.Now()
	w := workerImage()
	ops.run(500, 5000, w)
	ops.run(800, 8000, w)
	ops.offspring[500] = []Offspring{{PID: 800, PPID: 500, Image: w, Started: now.Add(-time.Minute), CreateTime: 8000, Depth: 1}}
	res := e.freezeDetached([]detachedRoot{{500, 5000}}, []uint32{500}, now, freezeAll)
	if len(res.frozen) != 0 || len(ops.suspended) != 0 {
		t.Fatalf("frozen %v", res.frozen)
	}
	if res.info == nil || len(res.info.Unconfirmed) != 1 || !res.info.Unchecked {
		t.Fatalf("not named as unchecked: %+v", res.info)
	}
}
