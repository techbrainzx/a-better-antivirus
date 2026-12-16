package service

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
)

func TestAudience(t *testing.T) {
	full, limited := []byte("full"), []byte("limited")
	for _, a := range []*alerts.Alert{nil, {}, {Baits: []alerts.BaitHit{{ID: "system"}}}} {
		if got := audienceOf(a).payload("", false, full, limited); !bytes.Equal(got, full) {
			t.Fatal("unscoped alert lost its normal delivery")
		}
	}
	owners := audienceOf(&alerts.Alert{Baits: []alerts.BaitHit{
		{AccountID: config.AccountID("501"), ID: config.AccountBaitID("503", "ignored")},
		{ID: config.AccountBaitID("502", "secondary")},
		{ID: "system"},
	}})
	for _, tc := range []struct {
		sid   string
		admin bool
		want  []byte
	}{
		{"501", false, limited}, {"502", false, limited}, {"503", false, nil}, {"", false, nil},
		{"503", true, full}, {"501", true, full},
	} {
		if got := owners.payload(tc.sid, tc.admin, full, limited); !bytes.Equal(got, tc.want) {
			t.Errorf("sid %q admin %t got %q want %q", tc.sid, tc.admin, got, tc.want)
		}
	}
	if got := owners.payload("501", false, full, nil); got != nil {
		t.Fatal("suppressed notice fell back to private payload")
	}
}

func TestAccountNotice(t *testing.T) {
	a := &alerts.Alert{ID: "incident", Title: "private title", Summary: "private summary", Status: "open", Tier: config.TierCritical,
		Process: &alerts.Process{Image: "private.exe"}, Baits: []alerts.BaitHit{{Account: "private owner", Path: "private folder"}}}
	for _, test := range []bool{false, true} {
		a.Test = test
		b, err := accountNotice(a, "de")
		var v notify.Envelope
		if err != nil || json.Unmarshal(b, &v) != nil || !v.ToastOnly || v.Toast == nil || v.Alert == nil || v.Lang != "de" ||
			v.Alert.ID != a.ID || bytes.Contains(b, []byte("private")) || (v.Toast.Style == notify.StyleTest) != test {
			t.Fatalf("invalid notice %s, %v", b, err)
		}
	}
	for _, quiet := range []*alerts.Alert{nil, {Tier: config.TierInfo}, {Status: "resolved", Tier: config.TierCritical}} {
		if b, err := accountNotice(quiet, "en"); err != nil || b != nil {
			t.Fatalf("unexpected notice %s, %v", b, err)
		}
	}
}
