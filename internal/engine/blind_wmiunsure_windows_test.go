package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A Defender change whose maker comes from a WMI report ABA couldn't tie to
// Windows' WMI service: that program is only named. The change is still
// put back where the program named would be judged dangerous (never
// weaker than when the report is trusted), but no one is frozen or cut off
// on that report, and a harmless program named changes nothing.
func TestDefenderUnsureWMIWriterOnlyNamed(t *testing.T) {
	const notepad = `C:\Windows\System32\notepad.exe`
	for _, c := range []struct {
		name    string
		image   string
		putBack bool
	}{
		{"a dangerous program named", blindLoader, true},
		{"a harmless program named", notepad, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := blindSetup("balanced")
			f.sigs[notepad] = f.sigs[blindPS]
			f.images[300] = c.image
			f.created = map[uint32]int64{300: 5}
			f.parents[300] = []procinfo.Ancestor{{PID: 50, Image: blindExp, CreateTime: 1}}
			n := 0
			oa := putBackCounter("exclusion", "exclusion unsure", 300, &n)
			oa.Image = c.image
			oa.Blind.WriterUnsure = true
			e.HandleAccess(oa)
			if (n == 1) != c.putBack {
				t.Fatalf("put back %d, want %v", n, c.putBack)
			}
			a := only(f)
			if a == nil {
				t.Fatal("no alert")
			}
			if hasPID(f.suspended, 300) || hasString(f.blocked, c.image) {
				t.Fatalf("acted on a program only an unconfirmed report named: suspended %v blocked %v", f.suspended, f.blocked)
			}
			if !strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "is only named") {
				t.Fatalf("reasons: %v", a.Verdict.Reasons)
			}
		})
	}
}
