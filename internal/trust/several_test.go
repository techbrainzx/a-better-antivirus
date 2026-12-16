package trust

import (
	"reflect"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "It's mine" on several alerts makes, for each, the very rule it makes on
// that alert alone; the ones that can't be trusted for good are skipped with
// Rule's reason.
func TestSeveralIsSingleTrustEach(t *testing.T) {
	signed := provenance.Result{Signed: true, Valid: true, Signer: "Backblaze"}
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	backup := &alerts.Alert{ID: "20261206-100000-aaaa", Time: t0, Kind: alerts.KindRead, Tier: config.TierWarn,
		Baits: []alerts.BaitHit{{ID: "aws"}}, Process: &alerts.Process{Image: "/opt/backblaze/bztransmit", Signature: signed}}
	unsigned := &alerts.Alert{ID: "20261206-100001-bbbb", Time: t0, Kind: alerts.KindRead, Tier: config.TierWarn,
		Baits: []alerts.BaitHit{{ID: "discord"}, {ID: "chrome-profile"}}, Process: &alerts.Process{Image: "/opt/tool/sync", SHA256: "ABCDEF0123"}}
	tricky := &alerts.Alert{ID: "20261206-100002-cccc", Time: t0, Kind: alerts.KindRead, Tier: config.TierCritical,
		Verdict: classify.Verdict{Evasion: true}, Baits: []alerts.BaitHit{{ID: "aws"}}, Process: &alerts.Process{Image: "/tmp/x/hider"}}
	nobody := &alerts.Alert{ID: "20261206-100003-dddd", Time: t0, Kind: alerts.KindRead, Tier: config.TierWarn}

	rules, trusted, skipped := Several([]*alerts.Alert{backup, tricky, unsigned, nobody})
	if !reflect.DeepEqual(trusted, []string{backup.ID, unsigned.ID}) || len(rules) != 2 {
		t.Fatalf("trusted %v, rules %+v", trusted, rules)
	}
	for i, a := range []*alerts.Alert{backup, unsigned} {
		want, why := Rule(a)
		if why != "" || !reflect.DeepEqual(rules[i], want) {
			t.Errorf("%s: bulk rule %+v, single %+v (%s)", a.ID, rules[i], want, why)
		}
	}
	if rules[1].SHA256 != "abcdef0123" || len(rules[1].Baits) != 2 || rules[0].Signer != "Backblaze" {
		t.Fatalf("rules not as narrow as one by one: %+v", rules)
	}
	if len(skipped) != 2 || skipped[0].ID != tricky.ID || skipped[0].Program != "hider" || skipped[1].ID != nobody.ID {
		t.Fatalf("skipped %+v", skipped)
	}
	for i, a := range []*alerts.Alert{tricky, nobody} {
		if _, why := Rule(a); skipped[i].Why != why || why == "" {
			t.Errorf("%s: skipped because %q, Rule says %q", a.ID, skipped[i].Why, why)
		}
	}
}

// The Strict check: programs ABA only warned about, one entry each, minus
// trusted, untrustable and vanished ones; nothing left, nothing to ask.
func TestStrictCheck(t *testing.T) {
	signed := func(s string) provenance.Result { return provenance.Result{Signed: true, Valid: true, Signer: s} }
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	n := 0
	mk := func(img string, sig provenance.Result, tier config.Tier, bait string, frozen bool) *alerts.Alert {
		n++
		a := &alerts.Alert{ID: "a" + string(rune('a'+n)), Time: t0.Add(time.Duration(-n) * time.Hour), Kind: alerts.KindRead, Tier: tier,
			Baits: []alerts.BaitHit{{ID: bait}}, Process: &alerts.Process{Image: img, Signature: sig, SHA256: "ff00"}}
		if frozen {
			a.AddAction(config.ActionFreeze, nil, "1 process frozen")
		}
		return a
	}
	sync1 := mk("/opt/sync/sync", signed("Sync Corp"), config.TierWarn, "aws", false)
	sync2 := mk("/opt/sync/sync", signed("Sync Corp"), config.TierWarn, "discord", false) // the same program again
	frozenWarn := mk("/opt/strictly/frozen", signed("Old Strict"), config.TierWarn, "aws", true)
	noted := mk("/opt/quiet/reader", signed("Quiet Inc"), config.TierInfo, "aws", false)
	critical := mk("/tmp/x/stealer", provenance.Result{}, config.TierCritical, "aws", true)
	gone := mk("/opt/gone/app", signed("Gone Ltd"), config.TierWarn, "aws", false)
	trusted := mk("/opt/mine/app", signed("Mine"), config.TierWarn, "aws", false)
	tricky := mk("/opt/hide/app", signed("Hide"), config.TierWarn, "aws", false)
	tricky.Verdict.Evasion = true
	test := mk("/tmp/aba-test", provenance.Result{}, config.TierWarn, "aws", false)
	test.Test = true
	list := []*alerts.Alert{sync1, sync2, frozenWarn, noted, critical, gone, trusted, tricky, test}

	mine, _ := Rule(trusted)
	exists := func(p string) bool { return p != "/opt/gone/app" }
	got := StrictCheck(list, []config.IgnoreRule{mine}, exists)
	if len(got) != 1 {
		t.Fatalf("want only the sync tool, got %+v", got)
	}
	g := got[0]
	if g.Image != "/opt/sync/sync" || g.Count != 2 || len(g.Rule.Baits) != 2 || !reflect.DeepEqual(g.Alerts, []string{sync1.ID, sync2.ID}) {
		t.Fatalf("%+v", g)
	}
	// Without the existence check, the vanished one is there too.
	if all := StrictCheck(list, []config.IgnoreRule{mine}, nil); len(all) != 2 {
		t.Fatalf("%+v", all)
	}
	// Nothing warned about: an empty list (the switch then just happens).
	if none := StrictCheck([]*alerts.Alert{frozenWarn, noted, critical, test}, nil, exists); len(none) != 0 {
		t.Fatalf("%+v", none)
	}
}
