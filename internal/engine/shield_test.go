package engine

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestDomainBlockOnlyAttributedRiskyPrograms(t *testing.T) {
	p := strikePlaces()
	for _, c := range []struct {
		name, path string
		sig        provenance.Result
		ct         int64
		catch      bool
	}{
		{"unknown user executable", p.curl, provenance.Result{}, 400, true},
		{"no start", p.curl, provenance.Result{}, 0, false},
		{"reused PID", p.curl, provenance.Result{}, 399, false},
		{"browser", p.browser, provenance.Result{Valid: true, Signed: true}, 400, false},
		{"portable browser", filepath.Join(filepath.Dir(p.curl), "firefox.exe"), provenance.Result{}, 400, false},
		{"proxy", filepath.Join(filepath.Dir(p.curl), "dnsproxy"), provenance.Result{}, 400, false},
		{"signed app", p.curl, provenance.Result{Valid: true, Signed: true}, 400, false},
		{"unclear signature", p.curl, provenance.Result{Unknown: true}, 400, false},
		{"trusted app", p.curl + "-bot", provenance.Result{}, 400, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, o, _ := strikeEngine(t, "balanced")
			o.images[stOther] = c.path
			o.parents[stOther] = nil
			o.sigs[c.path] = c.sig
			e.BlockedDomain(time.Now(), stOther, c.ct, "risk.example")
			a := caughtBy(o)
			if !c.catch {
				if a != nil || len(o.suspended) > 0 || len(o.blocked) > 0 {
					t.Fatalf("unexpected action: %+v %v", a, o.suspended)
				}
				return
			}
			if a == nil || a.Kind != alerts.KindDNSBlock || len(a.Baits) != 1 || a.Baits[0].Name != "risk.example" || !a.Did(config.ActionFreeze) || !needsDetails(a, a.Verdict, o.suspended) {
				t.Fatalf("expected attributed catch + report, got %+v (froze %v)", a, o.suspended)
			}
		})
	}
}

func TestDomainBlockResponseStaysReversible(t *testing.T) {
	if len(domainBlockActions(nil)) != 0 {
		t.Fatal("alert-only preferences overridden")
	}
	acts := domainBlockActions([]config.Action{config.ActionKill, config.ActionBlockProgram, config.ActionIsolate, config.ActionDisableAdapters})
	if len(acts) != 2 || !config.Has(acts, config.ActionFreeze) || !config.Has(acts, config.ActionBlockProgram) {
		t.Fatalf("unexpected response %v", acts)
	}
}

func TestDomainBlockPythonNeedsIdentifiedScript(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		read, changed, signed, want bool
	}{
		{"no readable script", false, false, false, false},
		{"changed script", true, true, false, false},
		{"script", true, false, false, true},
		{"signed interpreter", true, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, o, p := strikeEngine(t, "balanced")
			o.images[stOther] = p.python
			o.parents[stOther] = nil
			if tc.signed {
				o.sigs[p.python] = provenance.Result{Valid: true, Signed: true, Signer: "Python Software Foundation"}
			}
			path := filepath.Join(filepath.Dir(p.curl), "example.py")
			// The classifier evaluates the launch independently of the script
			// fingerprint. Give both checks the same synthetic invocation.
			e.classifier.CommandLine = func(pid uint32) string {
				if pid != stOther {
					return ""
				}
				return `"` + p.python + `" "` + path + `"`
			}
			e.classifier.ScriptOf = func(uint32, string) string { return path }
			n := 0
			e.classifier.Hash = func(file string) string {
				if !tc.read || file != path {
					return ""
				}
				n++
				if n > 1 && tc.changed {
					return "different"
				}
				return "verified"
			}
			e.BlockedDomain(time.Now(), stOther, 400, "risk.example")
			a := caughtBy(o)
			if tc.want && a != nil && (a.Process.Hosted == nil || a.Process.Hosted.Path != path || a.Process.Hosted.SHA256 != "verified") {
				t.Fatal("lost the script that triggered this alert")
			}
			if len(o.blocked) != 0 || tc.want != (a != nil) || tc.want != (len(o.suspended) > 0) {
				t.Fatalf("alert %v, suspended %v, blocked %v, hashes %d, verdict %+v", a != nil, o.suspended, o.blocked, n, e.classifier.Final(p.python, stOther, e.baitRef(DomainBlockID), o.sigs[p.python]))
			}
		})
	}
}
