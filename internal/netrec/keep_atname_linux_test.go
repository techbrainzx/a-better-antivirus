package netrec

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Final Linux run, line 10: that a running program's file was seen at its
// name is kept across a restart of the service, for that very process (its
// PID and its start) only. This test's own process stands in for it.
func TestKeptAtNameAcrossARestart(t *testing.T) {
	pid := uint32(os.Getpid())
	exe, err := os.Readlink("/proc/self/exe")
	var st unix.Stat_t
	if err != nil || unix.Stat("/proc/self/exe", &st) != nil {
		t.Skip("no /proc/self/exe")
	}
	old := New()
	old.now = func() time.Time { return at(0) }
	old.Started(pid, 1, at(-30), exe)
	old.Began(at(0), nil)
	old.ExecSeen(pid, at(-30), procinfo.Exec{Image: exe, Dev: st.Dev, Ino: st.Ino, AtName: true})
	old.now = func() time.Time { return at(60) }
	k, ok := old.Keep("boot-1")
	if !ok {
		t.Fatal("nothing kept")
	}
	var mine *KeptProc
	for i := range k.Procs {
		if k.Procs[i].PID == pid {
			mine = &k.Procs[i]
		}
	}
	if mine == nil || mine.AtName == nil || mine.AtName.Image != exe || mine.AtName.Ino != st.Ino {
		t.Fatalf("kept %+v, want its file at its name", mine)
	}
	b, _ := EncodeKept(k)
	back, err := DecodeKept(b, "boot-1")
	if err != nil {
		t.Fatal(err)
	}

	begin := func(k Kept) {
		r := New()
		r.now = func() time.Time { return at(120) }
		r.Started(pid, 1, at(-30), exe)
		r.RestoreAtBegin(k)
		r.Began(at(120), nil)
	}

	// Another start under that PID (a number used again): nothing taken.
	other := back
	other.Procs = append([]KeptProc(nil), back.Procs...)
	for i := range other.Procs {
		if other.Procs[i].PID == pid {
			other.Procs[i].Start = at(-3600)
		}
	}
	begin(other)
	if _, _, _, ok := procinfo.NotedAtNameOf(pid); ok {
		t.Fatal("taken for another start of that PID")
	}

	// Another file than the one running: nothing taken.
	wrong := back
	wrong.Procs = append([]KeptProc(nil), back.Procs...)
	for i := range wrong.Procs {
		if wrong.Procs[i].PID == pid {
			a := *wrong.Procs[i].AtName
			a.Ino++
			wrong.Procs[i].AtName = &a
		}
	}
	begin(wrong)
	if _, _, _, ok := procinfo.NotedAtNameOf(pid); ok {
		t.Fatal("taken for another file")
	}

	// The same process: taken back.
	begin(back)
	if img, _, ino, ok := procinfo.NotedAtNameOf(pid); !ok || img != exe || ino != st.Ino {
		t.Fatalf("not taken back: %q %d %v", img, ino, ok)
	}

	// A file whose entry says something impossible is set aside whole.
	bad := back
	bad.Procs = append([]KeptProc(nil), back.Procs...)
	for i := range bad.Procs {
		if bad.Procs[i].PID == pid {
			bad.Procs[i].AtName = &KeptAtName{Image: "usr/bin/x", Ino: 1}
		}
	}
	b, _ = EncodeKept(bad)
	if _, err := DecodeKept(b, "boot-1"); err == nil {
		t.Fatal("a relative name was believed")
	}
}
