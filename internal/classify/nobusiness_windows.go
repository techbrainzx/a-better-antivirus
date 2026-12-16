package classify

// A part of Windows with no business in an app's data.
//
// Stealers rarely read as themselves: they start a small Windows program
// (nslookup.exe, rasdial.exe, a dialer, a console tool) and run inside it,
// injected or hollowed out, so their reads come from a Microsoft-signed
// program in System32 or SysWOW64. Judged by who it is, such a program was
// only a warning, which Balanced doesn't freeze: the first bait opens went
// through, and it was held only once its reads added up to a sweep (PC test
// 2026-12-10, Formbook in rasdial.exe; 2026-12-14, AgentTesla in
// nslookup.exe). The look for injected code comes after the read, from the
// event log, and finds only what's plainly out of place.
//
// What such a program reads says more than who it is. A browser's saved
// passwords, a chat app's login, a wallet, another app's saved logins: no
// Windows program run as you in your session opens those on its own. The
// ones with a reason to are judged before this, or aren't touched: Windows
// Search and Defender (built in), Windows' services and backup (session 0),
// File Explorer (the file manager: you copying your folders) and the
// preview pane and thumbnails (prevhost, the COM surrogate), a program ABA
// knows the kind of (Notepad, Edge: readers.go), one run as administrator
// (left as before: an administrator's tools are judged by what they did,
// from the event log), and a bait you opened yourself (double-clicked in
// File Explorer). Your own files and developer logins are left as before:
// you open those in Windows' programs.

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// shellHelpers are the parts of Windows that open files for File Explorer
// in your session (previews, thumbnails, file properties, the copy engine)
// or that back up your files: they may touch any file you look at or copy.
var shellHelpers = set("prevhost.exe", "dllhost.exe", "openwith.exe", "filehistory.exe", "fhmanagew.exe", "sdclt.exe")

// byNoBusiness is the verdict for a part of Windows (Microsoft-signed,
// directly in System32 or SysWOW64) in your session that opened an app's
// data, which it has no business with (see the top of this file). v is
// its verdict so far, not critical. ok is false when the rule doesn't
// apply: v stands.
func (c *Classifier) byNoBusiness(v Verdict, image, name string, pid uint32, bait Bait, sig *provenance.Result, sigNote string) (Verdict, bool) {
	if sig == nil || !OSVendorSigned(*sig) || !proxied[bait.Secret] || v.Tier == config.TierCritical || v.Ignored || v.Builtin {
		return Verdict{}, false
	}
	w := c.Env.WinDir
	dir := filepath.Dir(image)
	if w == "" || !(paths.Same(dir, filepath.Join(w, "System32")) || paths.Same(dir, filepath.Join(w, "SysWOW64"))) {
		return Verdict{}, false
	}
	if shellHelpers[name] || windowsReaders[name] || c.FileManager(image) || c.ProtectedProcess(image) {
		return Verdict{}, false
	}
	if c.UserSession == nil || !c.UserSession(pid) {
		return Verdict{}, false // a service: judged as before
	}
	if c.Elevated != nil && c.Elevated(pid) {
		return Verdict{}, false
	}
	r := c.readerOf(image, pid, sig)
	if r.kind != readerNone {
		return Verdict{}, false // what it's for decides (readers.go)
	}
	if _, you := c.openedByYou(image, pid, bait, r); you != notYou {
		return Verdict{}, false
	}
	return Verdict{Tier: config.TierCritical, Unusual: true, Reasons: []string{
		name + " is part of Windows, but it opened " + secretWords(bait.Secret) + ", which it has no reason to: malware runs inside Windows programs to read them",
		sigNote}}, true
}
