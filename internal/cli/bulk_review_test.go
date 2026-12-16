package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

const bulkOlder = "20250103-011010-abcd"
const bulkRecent = "20261206-101010-1234"

func bulkExample(id, bait string) *alerts.Alert {
	return &alerts.Alert{ID: id, Kind: alerts.KindRead, Status: "open",
		Process: &alerts.Process{Image: "/example/mockreader", SHA256: strings.Repeat("a", 64)},
		Baits:   []alerts.BaitHit{{ID: bait}}}
}

func TestBulkReviewSingleDoesNotUndo(t *testing.T) {
	a := bulkExample(bulkOlder, "discord")
	a.Dispute = &alerts.Dispute{}
	load := func(string) (*alerts.Alert, error) { return a, nil }
	c := &config.Config{}
	ids := []string{a.ID}
	p, err := planBulk(c, ids, load)
	if err != nil || len(p.trusted) != 0 || len(p.skipped) != 1 || len(p.next) != 0 {
		t.Fatalf("unexpected proposal: %#v, %v", p, err)
	}
	if _, err := commitBulk(ids, p.digest, load, func(edit func(*config.Config) error) error { return edit(c) }); !errors.Is(err, errBulkReview) || !a.Dispute.Active() || len(c.Ignore) != 0 {
		t.Fatal("Not mine became a bulk approval")
	}
	a.Dispute = nil
	a.Process.SHA256 = ""
	p, err = planBulk(c, ids, load)
	if err != nil || len(p.skipped) != 1 {
		t.Fatal("missing fingerprint must require individual review")
	}
	for _, bad := range [][]string{{bulkRecent}, {bulkOlder, bulkOlder}, {"abcd"}} {
		if _, err := planBulk(c, bad, load); !errors.Is(err, errBulkReview) {
			t.Fatalf("accepted mismatched or duplicate selection: %v", bad)
		}
	}
}

func TestBulkReviewFinalScopesAndReceipt(t *testing.T) {
	old := bulkExample(bulkOlder, config.RealDataBait)
	recent := bulkExample(bulkRecent, "discord")
	entries := map[string]*alerts.Alert{old.ID: old, recent.ID: recent}
	ids := []string{old.ID, recent.ID}
	load := func(id string) (*alerts.Alert, error) { return entries[id], nil }
	existing := config.IgnoreRule{Path: old.Process.Image, SHA256: old.Process.SHA256, Baits: []string{"steam"}, Tricks: true}
	c := &config.Config{Ignore: []config.IgnoreRule{existing}}
	update := func(edit func(*config.Config) error) error { return edit(c) }
	p, err := planBulk(c, ids, load)
	if err != nil {
		t.Fatal(err)
	}
	rows := p.selected
	if len(rows) != 1 || len(rows[0].Baits) != 3 || rows[0].Baits[1] != config.RealDataBait || !rows[0].Tricks || rows[0].ID() == existing.ID() ||
		!slices.Equal(p.changed, []string{rows[0].ID()}) || !slices.Equal(p.changed, p.merged) || !slices.Equal(p.trusted, ids) || len(c.Ignore[0].Baits) != 1 {
		t.Fatalf("wrong merged scope: %#v", rows)
	}
	old.Dispute = &alerts.Dispute{}
	if _, err := commitBulk(ids, p.digest, load, update); !errors.Is(err, errBulkReview) {
		t.Fatal("accepted changed alert")
	}
	old.Dispute = nil
	c.Ignore[0].Tricks = false
	if _, err := commitBulk(ids, p.digest, load, update); !errors.Is(err, errBulkReview) {
		t.Fatal("accepted changed settings")
	}
	c.Ignore[0].Tricks = true
	if _, err := commitBulk(ids[1:], p.digest, load, update); !errors.Is(err, errBulkReview) {
		t.Fatal("accepted changed selection")
	}
	failed := errors.New("write failed")
	if receipt, err := commitBulk(ids, p.digest, load, func(edit func(*config.Config) error) error {
		draft := *c
		if err := edit(&draft); err != nil {
			return err
		}
		return failed
	}); receipt != nil || !errors.Is(err, failed) || c.Ignore[0].ID() != existing.ID() {
		t.Fatal("failed write left a receipt or changed the original")
	}
	committed, err := commitBulk(ids, p.digest, load, update)
	if err != nil || len(c.Ignore) != 1 || c.Ignore[0].ID() != rows[0].ID() {
		t.Fatalf("commit %v, %v", c.Ignore, err)
	}
	defer setDetails(jsonDetails)
	reloadErr := errors.New("reload failed")
	if err := committed.apply(func() error { return reloadErr }, nil); !errors.Is(err, reloadErr) {
		t.Fatal(err)
	}
	d := jsonDetails.(map[string]any)
	if d["saved"] != true || d["reloaded"] == true || !slices.Equal(d["approved"].([]string), []string{rows[0].ID()}) || !slices.Equal(d["trusted"].([]string), ids) {
		t.Fatalf("lost committed receipt on reload failure: %#v", d)
	}
	unchanged, err := planBulk(c, ids, load)
	if err != nil || len(unchanged.changed) != 0 || len(unchanged.merged) != 0 {
		t.Fatal("offered to revoke unchanged rule")
	}
	recent.Baits[0].AccountID = config.AccountID("second")
	distinct, err := planBulk(c, ids, load)
	if err != nil || len(distinct.selected) != 2 || len(distinct.changed) != 1 || distinct.changed[0] == rows[0].ID() {
		t.Fatalf("combined different accounts: %#v, %v", distinct, err)
	}
}

func TestBulkReviewSingleAndConflictingPins(t *testing.T) {
	a := bulkExample(bulkOlder, "discord")
	c := &config.Config{}
	load := func(string) (*alerts.Alert, error) { return a, nil }
	ids := []string{a.ID}
	p, err := planBulk(c, ids, load)
	if err != nil || len(p.selected) != 1 || len(p.changed) != 1 || len(p.merged) != 0 {
		t.Fatalf("single selection: %#v, %v", p, err)
	}
	final := p.selected[0]
	final.Script, final.ScriptSHA256 = "/example/script", strings.Repeat("b", 64)
	selected := final
	selected.ScriptSHA256 = strings.Repeat("c", 64)
	if coversSelection(final, selected) {
		t.Fatal("accepted a displaced script pin")
	}
}
