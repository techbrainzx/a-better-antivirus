package respond

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/remotelive"
)

// U04 round 4 (9): "It was me" on a program caught on its own whose
// remote session was cut too is about that session, as on a remote catch:
// it's remembered, so the next catch in that session doesn't cut it again.
func TestItWasMeCoversASessionCutWithAProgram(t *testing.T) {
	m := &classify.RemoteMark{Tool: "AnyDesk"}
	for _, a := range []*alerts.Alert{
		{Verdict: classify.Verdict{Remote: m}},
		{Verdict: classify.Verdict{SessionCut: m}},
	} {
		if sessionOf(a) != m {
			t.Fatalf("%+v: no session", a.Verdict)
		}
	}
	if sessionOf(&alerts.Alert{}) != nil {
		t.Fatal("an alert with no session")
	}
}

// Round 5: "It was me (my session)" is refused while someone is still
// connected with the keyboard at the other end (the remote person's own
// click, or one they talk the owner through on the phone); "It's mine" on
// an alert with no session isn't.
func TestItWasMeRefusedWhileConnected(t *testing.T) {
	was := RemoteKeysLive
	defer func() { RemoteKeysLive = was }()
	live := true
	RemoteKeysLive = func() (remotelive.Live, bool) { return remotelive.Live{Tool: "ScreenConnect"}, live }
	sess := &alerts.Alert{Verdict: classify.Verdict{SessionCut: &classify.RemoteMark{Tool: "AnyDesk"}}}
	err := LetRunGate(sess)
	if err == nil || !strings.Contains(err.Error(), "answer this when nobody is connected to this computer") || !strings.Contains(err.Error(), "ScreenConnect") {
		t.Fatalf("while connected: %v", err)
	}
	if err := LetRunGate(&alerts.Alert{}); err != nil {
		t.Fatalf("no session: %v", err)
	}
	live = false
	if err := LetRunGate(sess); err != nil {
		t.Fatalf("nobody connected: %v", err)
	}
}
