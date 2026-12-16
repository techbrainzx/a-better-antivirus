package cli

import (
	"errors"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/strictreview"
)

func TestStrictReviewTransaction(t *testing.T) {
	const path = "C:\\Program Files\\Acme\\Backup.exe"
	const signer = "Acme"
	exists := func(string) bool { return true }
	warning := &alerts.Alert{ID: "20261106-112031-91aa", Kind: alerts.KindRead, Tier: config.TierWarn,
		Process: &alerts.Process{Image: path, Signature: provenance.Result{Signed: true, Valid: true, Signer: signer}},
		Baits:   []alerts.BaitHit{{ID: "wallet"}}}
	list := []*alerts.Alert{warning}
	current := config.Default()
	current.StrictCheckOwed = true
	old := config.IgnoreRule{Path: path, Signer: signer, Baits: []string{"other"}}
	current.Ignore = []config.IgnoreRule{old}
	items, review, err := strictreview.Plan(current, list, exists)
	if err != nil || len(items) != 1 {
		t.Fatalf("plan %v %v", items, err)
	}
	id := items[0].Rule.ID()
	var historyErr, saveErr error
	history := func() ([]*alerts.Alert, error) { return list, historyErr }
	writes := 0
	update := func(edit func(*config.Config) error) error {
		draft := *current
		if err := edit(&draft); err != nil {
			return err
		}
		writes++
		if draft.Preset != "strict" || len(draft.Ignore) != 2 || draft.StrictCheckOwed || draft.Ignore[0].ID() != old.ID() || draft.Ignore[1].ID() != id {
			t.Fatalf("partial save: %+v", draft)
		}
		if saveErr != nil {
			return saveErr
		}
		current = &draft
		return nil
	}
	apply := func(token string, ids ...string) error {
		return commitStrict(token, ids, true, history, exists, update)
	}
	historyErr = errors.New("read failed")
	if !errors.Is(apply(review, id), historyErr) {
		t.Fatal("ignored failed history")
	}
	historyErr = nil
	if apply("", id) == nil || apply(review, id, id) == nil || apply(review, id, old.ID()) == nil {
		t.Fatal("accepted missing, duplicate or unreviewed approval")
	}
	warning.Baits[0].ID = "changed"
	if apply(review, id) == nil {
		t.Fatal("trusted changed scope")
	}
	warning.Baits[0].ID = "wallet"
	current.InstantFreeze = !current.InstantFreeze
	if apply(review, id) == nil {
		t.Fatal("accepted stale settings")
	}
	current.InstantFreeze = !current.InstantFreeze
	if writes != 0 {
		t.Fatal("write before validation")
	}
	saveErr = errors.New("preset write failed")
	if !errors.Is(apply(review, id), saveErr) || writes != 1 || len(current.Ignore) != 1 || current.Preset != "balanced" || !current.StrictCheckOwed {
		t.Fatal("failed save changed protection or trust")
	}
	saveErr = nil
	if err := apply(review, id); err != nil || writes != 2 || len(current.Ignore) != 2 {
		t.Fatalf("commit: %v", err)
	}
	if apply(review, id) == nil || writes != 2 {
		t.Fatal("replayed approval")
	}
}

func TestStrictEmptyReviewChanges(t *testing.T) {
	cfg := config.Default()
	_, review, err := strictreview.Plan(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	history := func() ([]*alerts.Alert, error) { return nil, nil }
	update := func(edit func(*config.Config) error) error { return edit(cfg) }
	if err := commitStrict(review, nil, true, history, nil, update); err != nil || cfg.Preset != "strict" || len(cfg.Ignore) != 0 {
		t.Fatalf("empty review: %v", err)
	}
}
