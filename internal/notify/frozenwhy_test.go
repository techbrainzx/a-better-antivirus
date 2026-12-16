package notify

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// The frozen popup's words fit what was run: a script, make or npm run is
// asked whether it's one of yours that does this, not told about games
// and cracks (final Mac test, make).
func TestTheFrozenWordsFitWhatRan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Mac and Linux paths")
	}
	for _, img := range []string{"/bin/bash", "/usr/bin/make", "/usr/local/bin/node"} {
		w := frozenWhy(&alerts.Alert{Process: &alerts.Process{Image: img}})
		if strings.Contains(w, "Games") || !strings.Contains(w, "script or build command") {
			t.Errorf("%s: %q", img, w)
		}
	}
	if w := frozenWhy(&alerts.Alert{Process: &alerts.Process{Image: "/Users/a/Downloads/FreeNitro"}}); !strings.Contains(w, "Games") {
		t.Errorf("a program: %q", w)
	}
}
