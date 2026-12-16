package alerts

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The latest alert (what the icon in the taskbar's corner shows) is the
// newest one that isn't only a note: a notice never turns the icon red.
func TestLatestSkipsNotes(t *testing.T) {
	note := &Alert{ID: "n", Status: StatusNoted}
	open := &Alert{ID: "o", Status: "open"}
	done := &Alert{ID: "d", Status: "resolved"}
	if got := Latest([]*Alert{note, nil, open, done}); got != open {
		t.Fatalf("got %v", got)
	}
	if got := Latest([]*Alert{note}); got != nil {
		t.Fatalf("notes only: got %v", got)
	}
}

// The service's later copy of an alert keeps what the CLI wrote meanwhile.
func TestMergeKeepsTheCLIsAnswer(t *testing.T) {
	t0 := time.Now()
	svc := &Alert{ID: "x", Status: "open", Baits: []BaitHit{{Path: `C:\b1`, Access: "read"}, {Path: `C:\b2`, Access: "read"}},
		Findings: &Findings{Answer: AnswerNoSign}}
	svc.Actions = []ActionResult{{Action: config.ActionFreeze, OK: true, Detail: "2 process(es) frozen", Time: t0}}
	disk := &Alert{ID: "x", Status: "resolved", Note: "let run again by you (nothing trusted)", Baits: []BaitHit{{Path: `C:\b1`, Access: "read"}},
		Actions: []ActionResult{{Action: config.ActionFreeze, OK: true, Detail: "2 process(es) frozen", Time: t0}, {Action: config.ActionKill, OK: true, Detail: "by you", Time: t0.Add(time.Second)}}}
	got := Merge(disk, svc)
	if got.Status != "resolved" || got.Note != disk.Note {
		t.Fatalf("resolution lost: %s / %s", got.Status, got.Note)
	}
	if len(got.Actions) != 2 || !got.Did(config.ActionKill) || len(got.Baits) != 2 || got.Findings == nil || got.Findings.Answer != AnswerNoSign {
		t.Fatalf("merged: %+v", got)
	}
	// Evidence the CLI saved before ending the program stays with the
	// service's later findings.
	disk.Findings = &Findings{Evidence: `C:\ProgramData\x\evidence\x`, MemoryImage: true}
	if got := Merge(disk, svc); got.Findings.Evidence == "" || !got.Findings.MemoryImage || got.Findings.Answer != AnswerNoSign {
		t.Fatalf("findings: %+v", got.Findings)
	}
	// Nothing written meanwhile: the service's copy as it is.
	open := &Alert{ID: "x", Status: "open"}
	if got := Merge(open, svc); got.Status != "open" || len(got.Actions) != 1 {
		t.Fatalf("plain: %+v", got)
	}
}

// The program that put its code into the browser you're using, killed from
// the CLI, leaves the alert open (the browser is still cut off): the CLI's
// note says so, and the service's later copy keeps it.
func TestMergeKeepsTheCLIsNoteOnAnOpenAlert(t *testing.T) {
	svc := &Alert{ID: "x", Status: "open"}
	disk := &Alert{ID: "x", Status: "open", Note: "killed the program that put its code into Chrome; Chrome's internet stays cut until you give it back",
		Actions: []ActionResult{{Action: config.ActionKill, OK: true, Detail: "by you", Time: time.Now()}}}
	if got := Merge(disk, svc); got.Status != "open" || got.Note != disk.Note || !got.Did(config.ActionKill) {
		t.Fatalf("merged: %+v", got)
	}
	svc.Note = "the service's own"
	if got := Merge(disk, svc); got.Note != "the service's own" {
		t.Fatalf("the service's note wins when it has one: %q", got.Note)
	}
}

func TestMergeKeepsTicks(t *testing.T) {
	disk := &Alert{ID: "x", Status: "open", Ticks: []string{StepKey("Kill it")}}
	svc := &Alert{ID: "x", Status: "open", Findings: &Findings{Answer: AnswerRead}}
	got := Merge(disk, svc)
	if len(got.Ticks) != 1 || !got.Ticked(StepKey(" Kill it ")) {
		t.Fatalf("lost: %+v", got)
	}
}

func TestTicks(t *testing.T) {
	a := &Alert{}
	k1, k2 := StepKey("one"), StepKey("two")
	if len(k1) != 12 || k1 == k2 {
		t.Fatalf("keys %q %q", k1, k2)
	}
	a.SetTick(k1, true)
	a.SetTick(k1, true)
	a.SetTick(k2, true)
	a.SetTick(k1, false)
	if a.Ticked(k1) || !a.Ticked(k2) || len(a.Ticks) != 1 {
		t.Fatalf("ticks %v", a.Ticks)
	}

}

func TestTodo(t *testing.T) {
	a := &Alert{Tier: config.TierCritical, Process: &Process{Image: "x.exe"}}
	if s, urgent := Todo(a); len(s) == 0 || !urgent {
		t.Fatal("a critical catch has the checklist")
	}
	a.Findings = &Findings{Steps: []string{"a"}, Answer: AnswerNoSign}
	if s, _ := Todo(a); len(s) < 2 {
		t.Fatal("a background check still running doesn't replace the checklist")
	}
	a.Findings.Finished = time.Now()
	if s, urgent := Todo(a); len(s) != 1 || urgent {
		t.Fatalf("finished findings: %v %v", s, urgent)
	}
	if s, _ := Todo(&Alert{Tier: config.TierCritical, Test: true, Process: &Process{}}); s != nil {
		t.Fatal("a test has nothing to do")
	}
}
