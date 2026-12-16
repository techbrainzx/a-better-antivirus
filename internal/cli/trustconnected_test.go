package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/remotelive"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
)

// Round 6 (the fifth re-check's Q4c): "It's mine", "It's mine" on several
// alerts and a timed trust on an alert about a remote session are refused
// while someone is still connected, as "It was me (my session)" is, and
// nothing is saved before that check has passed (the trust rule was saved
// first, and stayed when the resume was then refused).
func TestTrustRefusedWhileConnectedSavesNothing(t *testing.T) {
	defer func(l func(string) (*alerts.Alert, error), s func(...config.IgnoreRule) error, r func(string, string) (*respond.Report, error), k func() (remotelive.Live, bool)) {
		loadAlert, saveIgnore, resumeAlert, respond.RemoteKeysLive = l, s, r, k
	}(loadAlert, saveIgnore, resumeAlert, respond.RemoteKeysLive)
	live := true
	respond.RemoteKeysLive = func() (remotelive.Live, bool) { return remotelive.Live{Tool: "AnyDesk"}, live }
	a := &alerts.Alert{ID: "c1", Process: &alerts.Process{Image: "/Users/x/Downloads/invoice", PID: 4321},
		Verdict: classify.Verdict{Tier: config.TierCritical, SessionCut: &classify.RemoteMark{Tool: "AnyDesk"}}}
	loadAlert = func(string) (*alerts.Alert, error) { return a, nil }
	var saved, resumed int
	saveIgnore = func(...config.IgnoreRule) error { saved++; return nil }
	errStop := errors.New("stop here")
	resumeAlert = func(string, string) (*respond.Report, error) { resumed++; return &respond.Report{}, errStop }
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "answer this when nobody is connected to this computer") {
			t.Fatalf("%s while connected: %v", what, err)
		}
		if saved+resumed != 0 {
			t.Fatalf("%s: saved %d, let run %d before the refusal", what, saved, resumed)
		}
	}
	refused("It's mine", trustOne(a, false))
	refused("It's mine this once", trustOne(a, true))
	refused("It's mine on several", trustSeveral([]string{"c1", "c2"}))
	refused("trust for an hour", trustTimed("c1", "1h"))

	// Nobody connected: it goes on (to the resume, stopped here).
	live = false
	if err := trustOne(a, false); !errors.Is(err, errStop) || resumed != 1 {
		t.Fatalf("nobody connected: %v (let run %d)", err, resumed)
	}
}
