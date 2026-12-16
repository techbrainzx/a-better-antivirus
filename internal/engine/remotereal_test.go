package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Security review 2026-12-14, U04, real data: at the standard level a read
// of one app's real data is only noted, but while someone is connected in
// with the keyboard at the remote end, a program started during that
// session reading it is a remote-session catch; one running since before
// is still only noted, and so is the read once the session is over.
func TestRealReadDuringARemoteSession(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	img, sig := signedInstalled("AcmeArchiver")
	installed(t, img)
	for _, c := range []struct {
		name  string
		live  bool
		born  time.Duration
		catch bool
	}{
		{"started during the session", true, time.Minute, true},
		{"running since before it", true, -time.Hour, false},
		{"nobody connected", false, time.Minute, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ops, _ := realLevel(t, config.RealDataStandard)
			e.SetRemoteHooks(&RemoteHooks{ToolOf: func(string) string { return "" }, Mine: func() []config.RemoteMine { return nil }})
			now := time.Now()
			if c.live {
				e.NoteRemote([]RemoteSession{anyDeskIn}, now)
			}
			remoteBorn = func(int64) time.Time { return now.Add(c.born) }
			const pid = 424901
			ops.images[pid] = img
			ops.sigs[img] = sig
			e.HandleRealRead(chromeRead(t, pid, img))
			as := ops.alerts()
			if !c.catch {
				for _, a := range as {
					if a.Tier == config.TierCritical || len(a.Actions) > 0 {
						t.Fatalf("acted on: %s %+v", a.Title, a.Actions)
					}
				}
				return
			}
			if len(as) != 1 || as[0].Tier != config.TierCritical || as[0].Verdict.Remote == nil || !ops.frozen(pid) {
				t.Fatalf("want a remote-session catch with the reader frozen: %s", alertWords(as))
			}
		})
	}
}

// Mac test computer, round 3 (fix-final-mac-apps3): VS Code started while
// someone was connected (ssh, Screen Sharing). Its add-on part's one look at
// the keychain today, let go and noted, is VS Code starting, not the
// session's doing: no remote-session catch, the session left alone. The
// same read without that look (any other program's) is still caught.
func TestAddOnLookDuringARemoteSessionIsNotCut(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	img, sig := signedInstalled("AcmeEditorHelper")
	installed(t, img)
	for _, look := range []bool{true, false} {
		e, ops, _ := realLevel(t, config.RealDataStandard)
		e.SetRemoteHooks(&RemoteHooks{ToolOf: func(string) string { return "" }, Mine: func() []config.RemoteMine { return nil }})
		now := time.Now()
		e.NoteRemote([]RemoteSession{anyDeskIn}, now)
		remoteBorn = func(int64) time.Time { return now.Add(time.Minute) }
		const pid = 424902
		ops.images[pid] = img
		ops.sigs[img] = sig
		oa := chromeRead(t, pid, img)
		if look {
			oa.Real.AddOnHost, oa.Real.Budget = "VS Code", "look"
			e.handle(oa, nil)
		} else {
			e.HandleRealRead(oa)
		}
		as := ops.alerts()
		cut := false
		for _, a := range as {
			cut = cut || a.Verdict.Remote != nil || a.Tier == config.TierCritical
		}
		if look && cut {
			t.Fatalf("the add-on part's look was taken for the session's: %s", alertWords(as))
		}
		if !look && !cut {
			t.Fatalf("another program's read during the session wasn't caught: %s", alertWords(as))
		}
	}
}
