package alerts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestHeldAlertsOfferAnswers(t *testing.T) {
	for _, kind := range []string{KindOnline, KindAutostart, KindDNSBlock} {
		a := &Alert{ID: "alert", Kind: kind, Status: "open", Process: &Process{Image: "program"}}
		st := &config.State{Frozen: []config.FrozenProcess{{AlertID: a.ID}}}
		if got := Answers(a, st); !slices.Equal(got, []string{"kill", "resume"}) {
			t.Errorf("%s: got %v", kind, got)
		}
		if _, waiting, _ := CountsOf([]*Alert{a}, st); waiting != 1 {
			t.Errorf("%s missing from waiting count", kind)
		}
		st.Frozen = nil
		if len(Answers(a, st)) != 0 || Trustable(a) {
			t.Errorf("%s still actionable", kind)
		}
	}
}

func TestNoteHasNoNextSteps(t *testing.T) {
	a := &Alert{Status: StatusNoted, Kind: KindRead, Process: &Process{Image: "program"}}
	if got := NextSteps(a); len(got) != 0 {
		t.Fatalf("quiet note offered %v", got)
	}
}

func TestResolvedMergeKeepsLatestAnswer(t *testing.T) {
	disk := &Alert{ID: "alert", Status: "resolved", Note: "you trusted this program"}
	svc := &Alert{ID: disk.ID, Status: "resolved", Note: "killed"}
	if got := Merge(disk, svc); got.Note != disk.Note {
		t.Fatalf("lost answer: %q", got.Note)
	}
}

func TestMergeKeepsSeparateBaitOwners(t *testing.T) {
	a := BaitHit{ID: "login", Access: "read", AccountID: "one"}
	b := a
	b.AccountID = "two"
	if got := Merge(&Alert{Baits: []BaitHit{a, b}}, &Alert{Baits: []BaitHit{a}}); len(got.Baits) != 2 {
		t.Fatalf("lost hit: %+v", got.Baits)
	}
}

func TestLimitedHistoryUsesTimestampWithinSecond(t *testing.T) {
	dir := t.TempDir()
	ids := []string{"20261213-120000-ffff", "20261213-120000-eeee", "20261213-120000-0000", "20261213-115959-0000"}
	for i, id := range ids {
		body := []byte("null")
		if i != 0 {
			at := time.Date(2026, 12, 13, 12, 0, 0, i, time.UTC)
			if i == 3 {
				at = at.Add(-time.Second)
			}
			var err error
			body, err = json.Marshal(Alert{ID: id, Time: at})
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, id+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := listAt(dir, ids, 1); len(got) != 1 || got[0].ID != ids[2] {
		t.Fatalf("wrong latest: %+v", got)
	}
	if got := listAt(dir, ids, 0); len(got) != 3 || got[0].ID != ids[2] || got[1].ID != ids[1] {
		t.Fatalf("wrong list: %+v", got)
	}
}

func TestBlockedCountMatchesHoldingAlert(t *testing.T) {
	st := &config.State{Blocked: []config.BlockedProgram{{Path: "shared", AlertID: "old"}, {Path: "helper", AlertID: "held"}}}
	a := &Alert{ID: "new", Status: "open", Kind: KindOnline, Process: &Process{Image: "shared"}}
	b := &Alert{ID: "held", Status: "open", Kind: KindOnline, Process: &Process{Image: "launcher"}}
	if CutOff(a, st) || !CutOff(b, st) {
		t.Fatal("cut-off status did not follow the alert that holds the block")
	}
	if _, waiting, cut := CountsOf([]*Alert{nil, a, b}, st); waiting != 1 || cut != 1 {
		t.Fatalf("waiting %d cut off %d", waiting, cut)
	}
}
