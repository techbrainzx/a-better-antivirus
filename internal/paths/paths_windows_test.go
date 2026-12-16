package paths

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// Short names are expanded only for plain paths on a local drive: an
// audit event's path that names another computer, a device or a stream is
// left as it is, without asking Windows about it.
func TestLongOnlyPlainLocal(t *testing.T) {
	for _, p := range []string{`\\127.0.0.1\c$\PROGRA~1\x.txt`, `\\.\pipe\A~1`, `\\?\GLOBALROOT\Device\X\A~1`, `C:\Users\A~1.txt:stream`, `relative\A~1`} {
		start := time.Now()
		if got := Long(p); got != p {
			t.Errorf("Long(%q) = %q", p, got)
		}
		if time.Since(start) > 200*time.Millisecond {
			t.Errorf("Long(%q) took %v", p, time.Since(start))
		}
	}
	wintest.NeedsWindows(t, "8.3 short names on the disk")
	if got := Long(`C:\PROGRA~1`); got != `C:\Program Files` {
		t.Errorf("a plain local short name: %q", got)
	}
}
