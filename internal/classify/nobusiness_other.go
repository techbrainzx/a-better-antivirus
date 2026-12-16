//go:build !windows

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/provenance"

// byNoBusiness: on macOS and Linux a system program is judged by the whole
// chain of programs behind its read (rules_<os>.go): one that a program
// nobody vouches for started, or ran code in, is critical there already,
// and the system's own programs can't have code put into them by another
// program of yours the way Windows' can (macOS protects them; on Linux
// only a program's own starter may, and the chain names it).
func (c *Classifier) byNoBusiness(v Verdict, image, name string, pid uint32, bait Bait, sig *provenance.Result, sigNote string) (Verdict, bool) {
	return Verdict{}, false
}
