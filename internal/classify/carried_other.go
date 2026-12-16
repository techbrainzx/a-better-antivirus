//go:build !windows

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/provenance"

// byCarried: on macOS and Linux a runtime is judged by the chain that led
// to the read (byOrigin), the script it runs included: a script in a folder
// you can write to, run by something nothing vouches for, is critical
// whatever the runtime is signed by (see rules_darwin.go, rules_linux.go).
func (c *Classifier) byCarried(image, name string, pid uint32, sig *provenance.Result, sigNote string) (Verdict, bool) {
	return Verdict{}, false
}
