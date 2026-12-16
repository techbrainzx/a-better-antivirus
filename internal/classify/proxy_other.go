//go:build !windows

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/provenance"

// byProxy: on macOS and Linux every program in the chain that led to a
// read is judged already (rules_<os>.go); nothing to add.
func (c *Classifier) byProxy(v Verdict, image, name string, pid uint32, bait Bait, sig *provenance.Result, sigNote string) (Verdict, bool) {
	return Verdict{}, false
}
