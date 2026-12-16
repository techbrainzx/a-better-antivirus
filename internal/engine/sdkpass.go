package engine

import (
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// noSDKPass: a validly signed program reading cloud credentials (~/.aws)
// is let through as an SDK's standard lookup (classify), which raised
// nothing at all for a stealer signed with a bought certificate (security
// review 2026-12-14). Not for one that runs from where stealers come from
// (devFrom: Downloads, a temporary folder, an unpacked archive, a folder
// marked untrusted, a downloaded file) or that ABA first saw run this week
// (newlyArrived): those are judged as for any bait. A coding CLI or SDK
// tool installed earlier, per user or for everyone, keeps it.
//
// The vendor's own tooling reading its own store (the AWS CLI, an app
// built and signed by Amazon reading ~/.aws) is that store's owner, from
// anywhere and however new: it keeps the pass (round 3). Another vendor's
// new program reading it is still judged.
func (e *Engine) noSDKPass(cls *classify.Classifier, oa *detect.Access, image string, bait classify.Bait, sig provenance.Result, now time.Time) bool {
	if !sig.Valid || image == "" || storeVendor(config.CatalogBaitID(bait.ID), sig) {
		return false
	}
	return e.devFrom(cls, oa, image) != "" || newlyArrived(image, sig, now)
}

const (
	// newlyFor: first seen run by ABA this recently. A week covers a
	// stealer that waits a few days before it starts; software used
	// longer than that keeps the pass.
	newlyFor = 7 * 24 * time.Hour
	// recordGrace: ABA's record must have been running this long before
	// the program's first sight, or the program was there before ABA (in
	// its first day everything is "new" to it).
	recordGrace = 24 * time.Hour
)

// firstSeen asks ABA's record of what it saw run (tests replace it).
var firstSeen = classify.FirstSeen

// newlyArrived reports whether image, signed by sig, is a program ABA first
// saw run within newlyFor, well after its record began. From ABA's own
// record only (an update by the same signer keeps the old date), never the
// file's times.
func newlyArrived(image string, sig provenance.Result, now time.Time) bool {
	if !sig.Valid || sig.Signer == "" {
		return false
	}
	seen, began, ok := firstSeen(image, sig.Signer)
	if !ok || seen.IsZero() || began.IsZero() {
		return false
	}
	return now.Sub(seen) < newlyFor && seen.Sub(began) >= recordGrace
}

// sdkVendor is a shared credential store's vendor, as the operating
// system knows who signed a program: never by the name it shows alone
// (another company can register the same name elsewhere: security review
// 2026-12-14, round 4).
type sdkVendor struct {
	// teams: macOS Developer ID team identifiers (checked on the AWS CLI
	// v2 installer, 2026-12-14: "AMZN Mobile LLC (94KV3E626L)").
	teams []string
	// publishers: Windows certificate subjects and issuers
	// (provenance.Result.Publisher), each field as it must read; an empty
	// field isn't compared.
	publishers []string
	// packages: Linux, the package that owns the program.
	packages []string
}

var sdkVendors = map[string]sdkVendor{
	"aws": {
		teams: []string{"94KV3E626L"},
		publishers: []string{
			"O=Amazon.com Services LLC;L=Seattle;ST=Washington;C=US",
			"O=Amazon Web Services, Inc.;L=Seattle;ST=Washington;C=US",
			"O=AMZN Mobile LLC;L=Seattle;ST=Washington;C=US",
		},
		packages: []string{"awscli", "aws-cli", "awscli2", "python3-awscli", "aws-cli (snap)"},
	},
}

// publicCAs: who may have issued a vendor's Windows certificate. These are
// pinned: when a vendor moves to a certificate authority not listed here
// (or changes its certificate's subject or macOS team), its programs lose
// the pass until this and sdkVendors are re-pinned to the new one.
var publicCAs = []string{"DigiCert, Inc.", "DigiCert Inc", "Sectigo Limited", "Entrust, Inc.", "GlobalSign nv-sa"}

// COMBINE with part E: E's owner rule (ownerStarter, ownerstart.go) must call storeVendor, keeping the pinned identity.
//
// storeVendor reports whether the program sig describes is signed by the
// vendor of the shared store bait id stands for.
func storeVendor(id string, sig provenance.Result) bool {
	v, ok := sdkVendors[id]
	if !ok || !sig.Valid {
		return false
	}
	switch runtime.GOOS {
	case "darwin":
		s := strings.TrimSpace(sig.Signer)
		i := strings.LastIndex(s, " (")
		if i < 0 || !strings.HasSuffix(s, ")") {
			return false
		}
		return slices.Contains(v.teams, s[i+2:len(s)-1])
	case "windows":
		pub, issuer, ok := strings.Cut(sig.Publisher, ";IssuerO=")
		return ok && slices.Contains(v.publishers, pub) && slices.Contains(publicCAs, issuer)
	default:
		return slices.Contains(v.packages, sig.Signer)
	}
}
