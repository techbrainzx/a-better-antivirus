package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestDomainBlockSignedRuntimeRequiresIndependentRisk(t *testing.T) {
	e, o, p := strikeEngine(t, "balanced")
	o.images[stOther] = p.python
	o.parents[stOther] = nil
	o.sigs[p.python] = provenance.Result{Valid: true, Signed: true, Signer: "Python Software Foundation"}
	// A blocked lookup and a stable script identity are insufficient when
	// this run has no independent high-risk classification.
	script := `C:\Users\bob\Projects\example.py`
	e.classifier.ScriptOf = func(uint32, string) string { return script }
	e.classifier.CommandLine = func(uint32) string { return `"` + p.python + `" "` + script + `"` }
	e.classifier.Hash = func(string) string { return "verified" }
	e.BlockedDomain(time.Now(), stOther, 400, "risk.example")
	if caughtBy(o) != nil || len(o.suspended) != 0 || len(o.blocked) != 0 {
		t.Fatal("blocked lookup alone interrupted a signed runtime")
	}
}
