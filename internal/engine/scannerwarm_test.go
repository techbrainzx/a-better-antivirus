package engine

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// warmOps notes which files' signatures were checked.
type warmOps struct {
	*realOps
	mu      sync.Mutex
	checked []string
}

func (w *warmOps) Verify(p string) provenance.Result {
	w.mu.Lock()
	w.checked = append(w.checked, p)
	w.mu.Unlock()
	return provenance.Result{Signed: true, Valid: true, Signer: "Example Scan Ltd"}
}

func (w *warmOps) sawCheck(p string, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		ok := slices.Contains(w.checked, p)
		w.mu.Unlock()
		if ok {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// The program of each "This is my scanner" rule has its signature checked
// in the background when the service starts (its first Configure) and when
// a rule is saved (the next), with the check the judgment makes: so the
// first scan after a restart isn't judged only after it has ended (Mac look
// on 4h, round 3). Other rules' programs aren't checked; without the
// service's switch (the engine's own tests) nothing is.
func TestScannerSignaturesCheckedAhead(t *testing.T) {
	delay := scannerWarmDelay
	t.Cleanup(func() { scannerWarmDelay = delay })
	scannerWarmDelay = 0
	const scan, other, later = "/opt/scan/scan", "/opt/tool/tool", "/opt/scan2/scan2"

	o := &warmOps{realOps: newRealOps()}
	e := New(o, 1)
	e.WarmScanners = true
	cfg := config.Default()
	cfg.Ignore = []config.IgnoreRule{{Path: scan, Signer: "Example Scan Ltd", Scanner: true}, {Path: other}}
	e.Configure(cfg, config.NewState())
	if !o.sawCheck(scan, 2*time.Second) {
		t.Fatalf("at start: your scanner's signature wasn't checked ahead (checked %v)", o.checked)
	}
	// A rule saved: the configuration is loaded again.
	cfg2 := *cfg
	cfg2.Ignore = append(slices.Clone(cfg.Ignore), config.IgnoreRule{Path: later, Signer: "Example Scan Ltd", Scanner: true})
	e.Configure(&cfg2, config.NewState())
	if !o.sawCheck(later, 2*time.Second) {
		t.Fatalf("at save: the new scanner's signature wasn't checked ahead (checked %v)", o.checked)
	}
	if o.sawCheck(other, 50*time.Millisecond) {
		t.Fatalf("a rule that isn't a scanner's had its program checked: %v", o.checked)
	}

	off := &warmOps{realOps: newRealOps()}
	e2 := New(off, 1)
	e2.Configure(cfg, config.NewState())
	if off.sawCheck(scan, 200*time.Millisecond) {
		t.Fatal("checked without the service's switch")
	}
}
