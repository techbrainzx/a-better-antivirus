package classify

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestTimedTrustCachedClassifier(t *testing.T) {
	image := filepath.Join(t.TempDir(), "example.exe")
	sum := strings.Repeat("ba", 32)
	current := sum
	r := config.IgnoreRule{Path: image, Baits: []string{"pw"}, SHA256: sum, Signer: "Vendor"}
	cls := &Classifier{TimedTrust: []config.TimedTrust{{Rule: r, For: "restart"}}, Hash: func(string) string { return current }}
	active := true
	valid := provenance.Result{Valid: true, Signer: "Vendor"}
	match := func(path, bait string, sig *provenance.Result) bool {
		v, ok := cls.timedVerdict(path, 42, bait, sig, func(config.TimedTrust) bool { return active })
		return ok && v.Temporary && v.ByRule && v.Ignored
	}
	if !match(image, "pw", &valid) {
		t.Fatal("valid grant did not match")
	}
	if match(image, "other", &valid) || match(image+"2", "pw", &valid) || match(image, "pw", nil) ||
		match(image, "pw", &provenance.Result{Valid: true, Signer: "Other Vendor"}) ||
		match(image, "pw", &provenance.Result{Signer: "Vendor"}) {
		t.Fatal("broader than the approved identity or bait")
	}
	current = "changed"
	if match(image, "pw", &valid) {
		t.Fatal("changed file")
	}
	current, active = sum, false
	if match(image, "pw", &valid) {
		t.Fatal("cached match after expiry")
	}
	if _, ok := cls.TrapRule("pw", image, 42, valid); ok {
		t.Fatal("missing grant record trusted")
	}
}
