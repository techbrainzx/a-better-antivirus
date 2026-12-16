package classify

// A program that reads for another one.
//
// Plenty of trustworthy programs read whatever file they're told to: an
// archiver installed in Program Files, Windows' own tools, a signed
// command-line program. A stealer that never opens a file itself has one
// of them do it (pack the browser's folder into an archive, copy the
// wallet somewhere it can pick it up, or hand it to a tool that uploads a
// file it's given). Judged by itself, such a reader is installed or part
// of Windows: a note or a warning, never frozen, and what started it was
// never looked at. On macOS and Linux every program in the chain that led
// to a read is looked at already (rules_<os>.go). Here it's the launcher
// rule the scripting runtimes get (byLauncher): when the program the
// reader was started by is one nobody vouches for (no valid signature, in
// a folder you can write to), the read is that program's, and critical.
//
// Only for the data of apps that no honest helper of a stranger's reads:
// a browser's saved passwords and cookies, a chat app's login, a wallet,
// another app's saved logins. Your own files and developer logins are
// what your own backup scripts and build tools hand to an archiver or a
// signed command-line tool, started by a program of your own that's
// unsigned as often as not: judged as before. Nor for a program ABA knows
// the kind of (a browser, an editor, a sync or backup tool), which is
// weighed by what it has a reason to touch (readers.go), or before its
// signature is known (a browser of yours is never paused for this).

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// proxied are the kinds of secret a program reading for another is judged
// by that other for.
var proxied = set(SecretBrowser, SecretChat, SecretWallet, SecretApp)

// byProxy judges a reader that isn't critical by itself (v, from where it
// is and who signed it) by what started it, when it read an app's data
// (see the top of this file).
func (c *Classifier) byProxy(v Verdict, image, name string, pid uint32, bait Bait, sig *provenance.Result, sigNote string) (Verdict, bool) {
	if sig == nil || v.Tier == config.TierCritical || !proxied[bait.Secret] {
		return Verdict{}, false
	}
	if c.readerOf(image, pid, sig).kind != readerNone {
		return Verdict{}, false
	}
	return c.byLauncher(name, pid, bait, sigNote)
}
