package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Security review 2026-12-14, U04 round 2: in a remote-control session the
// person's own chat app, running since long before, attaching a password
// file is a remote-session catch (the session is cut, the app left alone);
// in an SSH session, or with nobody connected, it's judged as before.
func TestChatAttachDuringARemoteSession(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	tg := `C:\Users\u\AppData\Roaming\Telegram Desktop\Telegram.exe`
	sig := provenance.Result{Signed: true, Valid: true, Signer: "Telegram FZ-LLC"}
	warn := classify.Verdict{Tier: config.TierWarn, Reasons: []string{"x"}}
	for _, c := range []struct {
		name  string
		live  RemoteSession
		catch bool
	}{
		{"AnyDesk", anyDeskIn, true},
		{"Remote Desktop", rdpIn, true},
		{"SSH", sshIn, false},
	} {
		e, _, _ := remoteEngine(t, false, c.live)
		since := e.remote.since[strings.ToLower(c.live.Tool)]
		remoteBorn = func(int64) time.Time { return since.Add(-time.Hour) }
		v, plan := e.remoteVerdict(e.classifier, warn, tg, 4321, sig, "read", false)
		if !c.catch {
			if plan != nil {
				t.Fatalf("%s: %+v", c.name, v)
			}
			continue
		}
		if plan == nil || v.Tier != config.TierCritical || !v.NoStop || plan.reader != 4321 {
			t.Fatalf("%s: want the session cut and Telegram left alone: %+v %+v", c.name, v, plan)
		}
	}
}
