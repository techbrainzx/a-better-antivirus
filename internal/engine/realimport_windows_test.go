package engine

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// realStoreRead is pid (running image) reading file of the person's real
// store id (the recorder's naming).
func realStoreRead(t *testing.T, id string, pid uint32, image, file string) *detect.Access {
	t.Helper()
	for _, st := range baits.RealStores(realUser(), nil) {
		if st.ID == id {
			return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image,
				Path: filepath.Join(st.Root, file), Real: &detect.RealStore{ID: st.ID, Name: st.Name, Kind: st.Kind}}
		}
	}
	t.Skipf("no real store %s here", id)
	return nil
}

// The final Windows run (line 9, 2026-12-15): Edge, started from its
// shortcut, opened the real Chrome's `Local State` a moment after it
// started (alert b4f8: "msedge.exe read your real Chrome passwords and
// cookies", warn). That was its one look of the day, so its Desktop scan a
// minute later was "a second secret in a day": all eight Edge processes
// frozen (6e86). A genuine browser's look at another browser's list of
// profiles is an import probe, as on a fake profile: not told, not counted.
func TestEdgeLookingAtChromesLocalStateIsNotItsLook(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	ms := provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
	const pid = 424300
	ops.images[pid] = edgeExe
	ops.sigs[edgeExe] = ms
	ops.cmds = map[uint32]string{pid: `"` + edgeExe + `" --no-first-run`}
	e.classifier.Environ = func(uint32) []string { return []string{"TEST=1"} } // (its environment read, nothing driving it)
	e.HandleRealRead(realStoreRead(t, "chrome-profile", pid, edgeExe, "Local State"))
	if len(ops.alerts()) != 0 || len(ops.suspended) != 0 {
		t.Fatalf("Edge's look at Chrome's Local State: alerts %+v, suspended %v", ops.alerts(), ops.suspended)
	}
	// An environment ABA couldn't read (the careful case: drivenApp) is
	// no import probe: counted as before.
	e2, ops2, _ := realLevel(t, config.RealDataStandard)
	ops2.images[pid], ops2.sigs[edgeExe], ops2.cmds = edgeExe, ms, ops.cmds
	e2.classifier.Environ = func(uint32) []string { return nil }
	e2.HandleRealRead(realStoreRead(t, "chrome-profile", pid, edgeExe, "Local State"))
	if len(ops2.alerts()) == 0 {
		t.Fatal("Edge whose environment couldn't be read: its Local State look went unsaid")
	}
	// Its one look is still its own: reading another browser's real
	// passwords is that look (a warning), not held as a second secret.
	e.HandleRealRead(realStoreRead(t, "brave-profile", pid, edgeExe, `Default\Login Data`))
	as := ops.alerts()
	if len(as) != 1 || as[0].Tier == config.TierCritical || len(ops.suspended) != 0 {
		t.Fatalf("Edge's first real read after the probe: %+v, suspended %v", as, ops.suspended)
	}
}

// What stays: Edge started to be driven (a debugging port) is judged at
// that read as before, and so is a msedge.exe that isn't the genuine one
// (from Downloads), and any program that isn't a browser.
func TestLocalStateByADrivenOrFakeBrowserStillCounts(t *testing.T) {
	ms := provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
	for name, c := range map[string]struct {
		image, cmd string
	}{
		"driven":  {edgeExe, `"` + edgeExe + `" --remote-debugging-port=9222 --user-data-dir=C:\Users\bob\AppData\Local\Temp\x`},
		"fake":    {`C:\Users\bob\Downloads\msedge.exe`, `C:\Users\bob\Downloads\msedge.exe`},
		"vs code": {`C:\Program Files\Microsoft VS Code\Code.exe`, `"C:\Program Files\Microsoft VS Code\Code.exe"`},
	} {
		t.Run(name, func(t *testing.T) {
			e, ops, _ := realLevel(t, config.RealDataStandard)
			const pid = 424310
			ops.images[pid] = c.image
			ops.sigs[c.image] = ms
			ops.cmds = map[uint32]string{pid: c.cmd}
			e.HandleRealRead(realStoreRead(t, "chrome-profile", pid, c.image, "Local State"))
			if len(ops.alerts()) == 0 && len(ops.suspended) == 0 {
				t.Fatalf("%s reading Chrome's Local State was let go unsaid (logs %v)", name, ops.logs)
			}
		})
	}
}
