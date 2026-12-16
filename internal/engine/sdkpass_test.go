package engine

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/firstseen"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// (Cloud keys: noSDKPass.) "Newly arrived" comes from ABA's own record of what it saw run, never from
// the file's times: an updater replacing a program it has known for months
// (same signer) leaves it known; another signer's file at that path, or a
// program never seen before, is newly arrived.
func TestNewlyArrivedFromABAsRecord(t *testing.T) {
	clock := time.Now()
	s := firstseen.Open(filepath.Join(t.TempDir(), "first-seen.json")) // begun now
	marks, signers := map[string]string{}, map[string]string{}
	s.Now = func() time.Time { return clock }
	s.MarkOf = func(p string) (string, bool) { m := marks[p]; return m, m != "" }
	s.SignerOf = func(p string) string { return signers[p] }
	t.Cleanup(classify.SetFloor(s))

	app, fresh := "/opt/vendor/app", "/opt/fresh/app"
	if runtime.GOOS == "windows" {
		app, fresh = `C:\Users\bob\AppData\Local\Vendor\app.exe`, `C:\Users\bob\AppData\Local\Fresh\app.exe`
	}
	vendor := provenance.Result{Signed: true, Valid: true, Signer: "Vendor Ltd"}
	clock = clock.Add(60 * 24 * time.Hour)
	marks[app], signers[app] = "v1", "Vendor Ltd"
	s.Ran(app)
	clock = clock.Add(30 * 24 * time.Hour)

	// Its updater puts a new file in place: still the program of 30 days ago.
	marks[app] = "v2"
	s.Ran(app)
	if newlyArrived(app, vendor, clock) {
		t.Fatal("an update of a known program made it newly arrived")
	}
	// A file signed by someone else at that path: newly arrived.
	marks[app] = "x"
	if !newlyArrived(app, provenance.Result{Signed: true, Valid: true, Signer: "Other Co"}, clock) {
		t.Fatal("another signer's file in a known program's place")
	}
	// Never seen before: newly arrived.
	marks[fresh] = "f1"
	if !newlyArrived(fresh, vendor, clock) {
		t.Fatal("a program never seen run")
	}
	// Unsigned, or no record at all: not this rule's (others judge those).
	if newlyArrived(fresh, provenance.Result{}, clock) {
		t.Fatal("unsigned")
	}
	classify.SetFloor(nil)
	if newlyArrived(fresh, vendor, clock) {
		t.Fatal("no record")
	}
}

// Round 4: the shared store's vendor by who the system says signed it:
// the team on macOS, the certificate's subject and issuer on Windows, the
// owning package on Linux; never the name it shows alone.
func TestStoreVendor(t *testing.T) {
	r := func(signer, publisher string) provenance.Result {
		return provenance.Result{Signed: true, Valid: true, Signer: signer, Publisher: publisher}
	}
	amazonWin := "O=Amazon.com Services LLC;L=Seattle;ST=Washington;C=US;IssuerO=DigiCert, Inc."
	cases := map[string]struct {
		sig  provenance.Result
		want bool
	}{
		"darwin: AMZN Mobile LLC (94KV3E626L)":             {r("AMZN Mobile LLC (94KV3E626L)", ""), runtime.GOOS == "darwin"},
		"darwin: another team, the same name":              {r("AMZN Mobile LLC (ABCDE12345)", ""), false},
		"darwin: the name alone":                           {r("Amazon.com Services LLC", ""), false},
		"windows: Amazon's subject, a public CA":           {r("Amazon.com Services LLC", amazonWin), runtime.GOOS == "windows"},
		"windows: the same name registered elsewhere":      {r("Amazon.com Services LLC", "O=Amazon.com Services LLC;L=Dover;ST=Delaware;C=US;IssuerO=DigiCert, Inc."), false},
		"windows: Amazon's subject from a CA nobody knows": {r("Amazon.com Services LLC", "O=Amazon.com Services LLC;L=Seattle;ST=Washington;C=US;IssuerO=Cheap Certs Ltd"), false},
		"linux: the awscli package":                        {r("awscli", ""), runtime.GOOS == "linux"},
		"linux: the snap":                                  {r("aws-cli (snap)", ""), runtime.GOOS == "linux"},
		"Amazonas Trading LLC":                             {r("Amazonas Trading LLC", ""), false},
		"unsigned":                                         {provenance.Result{Signer: "awscli"}, false},
	}
	for name, c := range cases {
		if got := storeVendor("aws", c.sig); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if storeVendor("gcloud", r("AMZN Mobile LLC (94KV3E626L)", amazonWin)) {
		t.Error("Amazon isn't gcloud's vendor")
	}
}
