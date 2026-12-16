// Package provenance answers "who made this program, and does the operating
// system vouch for that?". The severity and trust logic is built on the
// answer: stealers are almost always programs nobody vouches for.
//
// Each operating system has its own way of knowing, in provenance_<os>.go:
//
//   - Windows: the Authenticode code signature (embedded or from a catalog).
//   - macOS: the code signature (codesign), Signer being the developer.
//   - Linux: there are no code signatures. The nearest thing is a file that an
//     installed package owns, in a folder only root can write to; Signer would
//     be the package or its vendor.
//
// Whatever the source, the rest of ABA only reads Result: Valid means "the
// operating system vouches for this file", Signer says for whom.
package provenance

import "strings"

// Result of checking a program file.
type Result struct {
	Signed  bool   `json:"signed"`            // claims a maker at all (has a signature)
	Valid   bool   `json:"valid"`             // and the operating system vouches for it (chain + hash verified)
	Signer  string `json:"signer,omitempty"`  // who: the publisher's display name
	Catalog bool   `json:"catalog,omitempty"` // Windows: signed through a system catalog, not in the file
	// Package: Windows, a Store app's file, vouched for by its package (the
	// package's full name): the file carries no signature of its own.
	Package string `json:"package,omitempty"`
	// ID is the program's own name inside its signature, on macOS (its
	// signing identifier: com.microsoft.VSCode). The signature covers it,
	// so it can't be changed without breaking the signature, unlike the
	// file's name. Empty elsewhere, and for code nobody vouches for.
	ID string `json:"id,omitempty"`
	// Publisher (Windows): the signing certificate's subject and issuer,
	// "O=…;L=…;ST=…;C=…;IssuerO=…": who the signer is, not only the name it
	// shows (another company can carry the same display name).
	Publisher string `json:"publisher,omitempty"`
	Error     string `json:"error,omitempty"`
	// Unknown: it couldn't be checked, for a reason the program itself
	// had no hand in (Unchecked says which): not vouched for, but no sign
	// it isn't either. A file the program kept ABA from checking (holding
	// it, a link, a stream, a file it deleted or made unreadable) isn't
	// Unknown: that's taken as no signature at all (Error says why).
	Unknown bool `json:"unknown,omitempty"`
	// Unchecked is why it's Unknown (one of the Unchecked* words).
	Unchecked string `json:"unchecked,omitempty"`
	// Revoked: the signature was cancelled by whoever issued it (found
	// out in the background, see revoke.go): Signed, but not Valid, and
	// judged as if unsigned.
	Revoked bool `json:"revoked,omitempty"`
	// revKey is what the background check knows the signature by (its
	// certificate on Windows); "" when it's never asked about.
	revKey string
	// cdhashes are the file's code fingerprints as its signature gives
	// them (macOS: each hash type's, lower-case hex, space between), team
	// its developer's team: for telling whether the file is the code a
	// process runs (running_darwin.go). "" elsewhere.
	cdhashes, team string
}

// Why a file's signature is Unknown.
const (
	// UncheckedSlow: checking it took too long (a slow or busy disk, a
	// cold cache, a very big file).
	UncheckedSlow = "slow"
	// UncheckedBusy: ABA had too many other files under way to look at
	// it (some of them stuck): no reason to let it go, nor to hold the
	// lack of an answer against it.
	UncheckedBusy = "busy"
	// UncheckedError: ABA's own look failed (a bug, logged).
	UncheckedError = "error"
	// UncheckedBig: too big to check before the alert (checking means
	// reading all of it: a program padded to gigabytes isn't given the
	// seconds that takes). Never a pass, never the genuine app.
	UncheckedBig = "big"
	// UncheckedCloud: its contents are in the cloud, not on this PC.
	UncheckedCloud = "cloud"
	// UncheckedUnsupported: this system can't look at it safely.
	UncheckedUnsupported = "unsupported"
	// UncheckedChanged: it changed while it was checked, twice (macOS): not
	// vouched for, and not taken for a sign that ABA couldn't look (a
	// program doing the changing is held to what it does).
	UncheckedChanged = "changed"
)

func (r Result) String() string { return describe(r) }

// NotItsDoing reports whether r is Unknown for a reason that says nothing
// about the file (a slow or busy disk, ABA too busy, ABA's own error): no
// reason to let it go, nor to hold it against a program where only an
// administrator could have put it, or the genuine app at home.
func (r Result) NotItsDoing() bool {
	switch r.Unchecked {
	case UncheckedSlow, UncheckedBusy, UncheckedError:
		return true
	}
	return false
}

// SignedBy reports whether signer (a Result's Signer) is the publisher want
// names: want is part of the publisher's name, or several such parts with
// "|" between them, for an app whose publisher signs as more than one name
// (a company and the one that bought it, the name it signs with on Windows
// and on macOS). An empty want names nobody.
//
// On macOS a Signer is "Legal Name (TEAMID)", both written by Apple: a part
// "(TEAMID)" names the developer's team (the signer's last bracket, that
// exactly), and a part "^Legal Name (" that legal name, the whole of it
// (with any team), never a name that merely contains or starts with it.
func SignedBy(signer, want string) bool {
	s := strings.ToLower(strings.TrimSpace(signer))
	name, team := splitSigner(s)
	for _, w := range strings.Split(want, "|") {
		w = strings.ToLower(strings.TrimSpace(w))
		if exact, ok := strings.CutPrefix(w, "^"); ok {
			exact = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(exact), "("))
			if exact != "" && name == exact {
				return true
			}
			continue
		}
		if teamPart(w) {
			if team == w {
				return true
			}
			continue
		}
		if w != "" && strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// splitSigner splits a macOS signer "legal name (teamid)" into its name
// and its last bracket, "(teamid)" ("" and the whole name when there's
// none).
func splitSigner(s string) (name, team string) {
	if i := strings.LastIndex(s, " ("); i >= 0 && strings.HasSuffix(s, ")") && teamPart(s[i+1:]) {
		return strings.TrimSpace(s[:i]), s[i+1:]
	}
	return s, ""
}

// teamPart: "(teamid)", ten letters or digits in brackets.
func teamPart(w string) bool {
	if len(w) != 12 || w[0] != '(' || w[11] != ')' {
		return false
	}
	for _, c := range w[1:11] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
