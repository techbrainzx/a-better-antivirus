package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A file manager that set itself as the folder opener (a plain command, told
// about) and is then started as administrator by the person, through the
// prompt, soon after its normal start: no trick, as in the base. Nothing
// links a program started as administrator to the folder opener but the
// chain of who started it.
func TestFolderOpenerRunAsAdminIsNoTrick(t *testing.T) {
	e, f := elSetup("balanced")
	fm := `C:\Program Files\7-Zip\7zFM.exe`
	e.Armed = func(id string) string {
		if id == "folder" {
			return "7zFM.exe"
		}
		return ""
	}
	e.Configure(e.cfg, stateWithAll())
	f.images[3300], f.elevated[3300] = fm, true
	f.parents[3300] = []procinfo.Ancestor{{PID: 100, Image: elExplorer, CreateTime: 1}}
	if tr, ok := e.classifier.ElevatedByTrick(3300, fm); ok {
		t.Errorf("judged a trick: %+v", tr)
	}
}
