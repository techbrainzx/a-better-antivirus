package service

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountTrustDoesNotCloseForeignAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.exe")
	rules := []config.IgnoreRule{{Path: path, AccountID: config.AccountID("alex"), Baits: []string{config.RealDataBait}}}
	a := &alerts.Alert{Process: &alerts.Process{Image: path}, Baits: []alerts.BaitHit{{ID: config.RealDataBait, AccountID: config.AccountID("sam")}}}
	if trustedBy(rules, a) {
		t.Fatal("foreign rule closed the catch")
	}
	a.Baits[0].AccountID = rules[0].AccountID
	if !trustedBy(rules, a) {
		t.Fatal("owner's rule not applied")
	}
	rules[0].AccountID = ""
	if !trustedBy(rules, a) {
		t.Fatal("administrator rule no longer covers both accounts")
	}
}
