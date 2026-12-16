package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A signed program in your own folders, as a download that installs per user
// is.
const quickApp = `C:\Users\bob\AppData\Local\Programs\quickgrab\quickgrab.exe`

// firstSeenAt makes ABA's record say the program was first seen run seenAgo
// ago, in a record begun begunAgo ago.
func firstSeenAt(t *testing.T, seenAgo, begunAgo time.Duration) {
	t.Helper()
	old := firstSeen
	firstSeen = func(string, string) (time.Time, time.Time, bool) {
		now := time.Now()
		return now.Add(-seenAgo), now.Add(-begunAgo), true
	}
	t.Cleanup(func() { firstSeen = old })
}

// Security review 2026-12-14: a signed program reading ~/.aws was let
// through as an SDK's standard lookup wherever it ran from. Now one that
// runs from Downloads (or another place stealers run from), or that ABA
// first saw run this week, is judged as for any bait; a signed tool used for
// longer, per user (an npm-installed CLI: TestSignedSDKReadOfAWSIsNotAnAlert)
// or for everyone, still isn't an alert.
func TestSignedProgramReadingCloudKeys(t *testing.T) {
	for _, c := range []struct {
		name    string
		image   string
		seenAgo time.Duration
		alert   bool
	}{
		{"signed, run from Downloads", `C:\Users\bob\Downloads\CloudSync.exe`, 60 * 24 * time.Hour, true},
		{"signed, first seen run an hour ago", quickApp, time.Hour, true},
		{"signed, per user, used for two months", quickApp, 60 * 24 * time.Hour, false},
		{"signed, installed for everyone", `C:\Program Files\Cloud Co\cloud.exe`, 60 * 24 * time.Hour, false},
		// Round 3: the vendor's own tooling reading its own store is its
		// owner, however new and wherever it runs from; a company merely
		// named like it isn't.
		// (The genuine CLI in its own install folder retires the decoy: its
		// own rule. This is an SDK app of Amazon's, installed per user.)
		{"Amazon's own SDK app, first seen an hour ago", `C:\Users\bob\AppData\Local\Programs\AWS VPN Client\AWSVPNClient.exe`, time.Hour, false},
		{"an app signed by Amazon, from Downloads", `C:\Users\bob\Downloads\AWSToolkit.exe`, time.Hour, false},
		{"Amazonas Trading's new app", quickApp, time.Hour, true},
		{"another vendor's new SDK app", quickApp, time.Hour, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			firstSeenAt(t, c.seenAgo, 200*24*time.Hour)
			e, f := setup("balanced")
			e.mu.Lock()
			e.cfg.User.Downloads = `C:\Users\bob\Downloads`
			e.mu.Unlock()
			signer := "Cloud Co Ltd"
			switch {
			case strings.HasPrefix(c.name, "Amazon's") || strings.Contains(c.name, "signed by Amazon"):
				signer = "Amazon.com Services LLC"
			case strings.HasPrefix(c.name, "Amazonas"):
				signer = "Amazonas Trading LLC"
			case strings.HasPrefix(c.name, "another vendor"):
				signer = "Google LLC"
			}
			signed(f, c.image, signer)
			if signer == "Amazon.com Services LLC" {
				f.sigs[c.image] = provenance.Result{Signed: true, Valid: true, Signer: signer,
					Publisher: "O=Amazon.com Services LLC;L=Seattle;ST=Washington;C=US;IssuerO=DigiCert, Inc."}
			}
			f.images[3401] = c.image
			e.HandleAccess(ev(3401, c.image, awsBait, 1))
			a := only(f)
			if c.alert && (a == nil || (a.Tier != config.TierWarn && a.Tier != config.TierCritical)) {
				t.Fatalf("want an alert: %+v", a)
			}
			if !c.alert && a != nil && a.Tier != config.TierInfo {
				t.Fatalf("want no alert: %+v", a)
			}
		})
	}
}
