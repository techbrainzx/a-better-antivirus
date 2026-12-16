package classify

import "testing"

func setForeign(p *proc, f string) { p.foreign = f }

const scanBaitPath = "/home/a/Desktop/passwords.txt"

// Packaged ClamAV in the system's tool folder needs no "This is my
// scanner" (which is never offered there): a full scan by it, started by
// its own service or from your terminal, is quiet already, every bait of
// several apps (an indexer, by its package: rules_linux.go).
func TestPackagedClamAVScanIsQuietWithoutAnAnswer(t *testing.T) {
	for _, parent := range []uint32{1, 20} {
		procs := session()
		procs[80] = proc{parent: parent, image: "/usr/bin/clamscan", args: []string{"clamscan", "-r", "/home/a"}}
		world(t, procs)
		c := &Classifier{Env: DefaultEnv()}
		sig := view.Verify("/usr/bin/clamscan")
		for _, id := range []string{"documents-passwords", "chrome-cookies", "telegram", "seed-phrase"} {
			v := c.Final("/usr/bin/clamscan", 80, Bait{ID: id, Secret: SecretFiles, Path: scanBaitPath}, sig)
			if !v.Ignored || v.ByScanner {
				t.Fatalf("parent %d, %s: packaged clamscan judged %s: %v", parent, id, v.Tier, v.Reasons)
			}
		}
		if !c.SweepExempt("/usr/bin/clamscan", 80, &sig) {
			t.Fatalf("parent %d: packaged clamscan's full scan is a sweep", parent)
		}
	}
}
func personMachO(t *testing.T) string { return "" }

// useCode: the code the run has loaded (nil: none known).
func useCode(c *Classifier, code []string) {
	if code != nil {
		c.CodeFiles = func(uint32) ([]string, error) { return code, nil }
	}
}
