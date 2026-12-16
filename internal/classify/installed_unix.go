//go:build darwin || linux

package classify

// macOS's and Linux's side of installed.go: the facts about a program
// where only root can have put it that nothing vouches for (on Linux no
// package owns it, on a Mac it has no valid signature), the programs that
// used to get the gentle "an administrator installed it by hand" warning
// for where they are alone.

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// flatDirs are the folders that hold many products' programs side by side
// (a bin folder): no product's folder of its own.
var flatDirs = set("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec", "/usr/lib",
	"/usr/local/libexec", "/usr/local/lib", "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/lib64", "/usr/lib32", "/lib", "/lib64")

// handInstalled judges me, a program only root can have put where it is
// that nothing vouches for (see judgeInstall). links is the chain that led
// to the read, me first.
func handInstalled(links []link) (*InstallMark, string, bool) {
	me := &links[0]
	f := installFacts{Folder: filepath.Dir(me.image), Posed: posedUnix(me.image)}
	if view.Born != nil {
		// (No later than ABA first saw this very file run: floor.go.)
		f.Born = Arrival(me.image, provenance.Result{}, view.Born(me.image))
	} else {
		f.Ageless = true
	}
	if f.Posed == "" {
		f.Owner, f.Vouched = unixFolder(me.image, f.Born)
	}
	if f.Vouched == "" {
		for i := 1; i < len(links); i++ {
			if l := &links[i]; l.kind == kindShell && l.code == codeInput && l.terminal != "" {
				f.Vouched = "run from a terminal (" + l.name + " on " + l.terminal + ")"
				break
			}
		}
	}
	if f.Vouched == "" && view.Receipt != nil {
		if r := view.Receipt(me.image); r != "" {
			f.Vouched = "installed by the package " + r
		}
	}
	return judgeInstall(f, timeNow())
}

// unixFolder says whose folder image is in, going by the other programs in
// it that were there well before it arrived (see settleFolder): owner when
// they're all another product's (a package's, or signed by one maker),
// vouched when the folder had programs before it that aren't (an update).
// Never for a folder of many products' programs (flatDirs). arrived: when
// it arrived (zero: not known).
func unixFolder(image string, arrived time.Time) (owner, vouched string) {
	dir := filepath.Dir(image)
	if flatDirs[dir] || view.Siblings == nil || view.Born == nil {
		return "", ""
	}
	var sibs []siblingFact
	for _, n := range view.Siblings(dir) {
		if len(sibs) >= siblingMax {
			break
		}
		if n == filepath.Base(image) || strings.HasPrefix(n, ".") {
			continue
		}
		p := filepath.Join(dir, n)
		sig := view.Verify(p)
		sibs = append(sibs, siblingFact{Name: n, Born: view.Born(p), Exe: true, Valid: sig.Valid, Signer: sig.Signer})
	}
	owner, own, _ := settleFolder(arrived, "", sibs)
	if own {
		vouched = "an update in its own product's folder"
	}
	return owner, vouched
}

// UntrustedInstall reports whether image (running as pid) is a program
// only root can have put where it is that lost the gentle treatment (see
// installed.go).
func (c *Classifier) UntrustedInstall(image string, pid uint32) bool {
	if image == "" || pid == 0 {
		return false
	}
	v, _ := c.byOrigin(image, filepath.Base(image), pid, nil, "")
	return v.Installed != nil
}

// ArrivedLongAgo makes the classifier take the files at paths as having
// arrived long ago: for other packages' tests that put a program in a
// root-only folder the way an installer did, long before (a test can't
// set a file's birth time back). undo puts things back.
func ArrivedLongAgo(paths ...string) (undo func()) {
	old := view.Born
	long := map[string]bool{}
	for _, p := range paths {
		long[p] = true
	}
	view.Born = func(p string) time.Time {
		if long[p] {
			return timeNow().Add(-10 * 365 * 24 * time.Hour)
		}
		if old == nil {
			return time.Time{}
		}
		return old(p)
	}
	return func() { view.Born = old }
}

// Arrived is when the file at path arrived, as the rules here read it
// (zero: not known): for the engine's own rules about how new a program is.
func Arrived(path string) time.Time {
	if view.Born == nil {
		return time.Time{}
	}
	return view.Born(path)
}
