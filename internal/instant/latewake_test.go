package instant

import (
	"strings"
	"testing"
	"time"
)

func TestLateWakeLine(t *testing.T) {
	late := []Thread{{PID: 900, TID: 1, WaitTime: 990}, {PID: 900, TID: 2, WaitTime: 995}}
	if d := lateBy(1000, late); d != 10*tickLen {
		t.Fatalf("late by %v", d)
	}
	names := func(pid uint32) string { return map[uint32]string{900: `C:\Program Files\Opera\opera.exe`}[pid] }
	l := lateWakeLine(`C:\x\Login Data`, 1000, late, names, 0, 900)
	for _, want := range []string{"the guard woke late, about 156 ms after the open", "looking back to the open (2 threads waiting since then: pid 900 C:\\Program Files\\Opera\\opera.exe)", "an open broke its oplock", "its opener: pid 900 C:\\Program Files\\Opera\\opera.exe, which woke when the guard let go"} {
		if !strings.Contains(l, want) {
			t.Errorf("no %q in %q", want, l)
		}
	}
	if l := lateWakeLine("p", 1000, late[:1], func(uint32) string { return "" }, 0xC0000120, 0); !strings.Contains(l, "(1 thread waiting since then: pid 900 ?)") || !strings.Contains(l, "status 0xc0000120, not by an open") || !strings.Contains(l, "no opener named") {
		t.Errorf("%q", l)
	}
	if lateBy(1000, nil) != 0 {
		t.Fatal("nobody late: 0")
	}
	_ = time.Second
}
