package procinfo

import (
	"testing"
	"time"
)

func TestParseProcStatBusy(t *testing.T) {
	got, ok := parseProcStatBusy([]byte("cpu  100 5 50 9000 40 3 2 1 7 0\ncpu0 1 2 3 4 5 6 7 8 9 10\n"))
	if want := (100 + 5 + 50 + 3 + 2 + 1) * 10 * time.Millisecond; !ok || got != want {
		t.Fatalf("busy %v %v, want %v", got, ok, want)
	}
	if _, ok := parseProcStatBusy([]byte("intr 1 2 3\n")); ok {
		t.Fatal("not a cpu line")
	}
	if b, ok := SystemBusy(); !ok || b <= 0 {
		t.Fatalf("SystemBusy = %v, %v", b, ok)
	}
}
