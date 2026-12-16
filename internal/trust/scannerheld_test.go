package trust

import (
	"reflect"
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// heldCatch is the catch a scan typed at a terminal really gets (the
// final Linux run, osqueryi from /opt/osquery typed in Konsole): the
// day's allowance held it at its second secret, before any sweep (no
// Verdict.Swept), with the two units of that day on the hold.
func heldCatch(image string, sig provenance.Result) *alerts.Alert {
	a := &alerts.Alert{ID: "252e", Process: &alerts.Process{Image: image, Signature: sig, SHA256: "ab"}}
	a.Verdict.Budget = &classify.BudgetMark{Lineage: "terminal:1000", Who: "commands run in your terminals",
		Read: []string{"wallet recovery phrase (Documents)", "password list in your home folder"}, Tool: "other", Program: "osqueryd",
		Image: image, Units: []string{"bait:files:/home/tester/documents", "bait:files:/home/tester"}, Plain: true}
	a.Baits = []alerts.BaitHit{{ID: "home-passwords", Access: "read"}}
	return a
}

// A hold at the second secret offers "This is my scanner" for a program
// that qualifies in every other way, and the rule it saves is the one a
// sweep's would be. Everything that refuses a sweep refuses a hold, and so
// does anything about the hold that isn't a scan.
func TestScannerOfferAtTheAllowancesHold(t *testing.T) {
	installed, signer, maker, yours := scanPlaces()
	needInstalled(t, installed)
	valid := provenance.Result{Signed: true, Valid: true, Signer: signer}

	a := heldCatch(installed, valid)
	if !ScannerOffer(a) {
		t.Fatalf("not offered at the hold: %s", scannerWhyNot(a))
	}
	rule, why, _ := ScannerRule(a)
	if why != "" || !rule.Scanner || rule.Path != installed || rule.Signer != maker {
		t.Fatalf("rule %+v, why %q", rule, why)
	}

	tool := "/usr/bin/python3"
	sysTool := "/usr/bin/yara"
	if runtime.GOOS == "windows" {
		tool, sysTool = `C:\Program Files\Python313\python.exe`, ""
	}
	if runtime.GOOS == "darwin" {
		sysTool = ""
	}
	cases := []struct {
		name string
		edit func(a *alerts.Alert)
	}{
		{"not held, not a sweep", func(a *alerts.Alert) { a.Verdict.Budget = nil }},
		{"one unit only", func(a *alerts.Alert) { a.Verdict.Budget.Units = a.Verdict.Budget.Units[:1] }},
		{"the same unit twice", func(a *alerts.Alert) { a.Verdict.Budget.Units[1] = a.Verdict.Budget.Units[0] }},
		{"something else against it before the hold", func(a *alerts.Alert) { a.Verdict.Budget.Plain = false }},
		{"a reader nothing vouches for", func(a *alerts.Alert) { a.Verdict.Budget.Clear = true }},
		{"it sends what it reads", func(a *alerts.Alert) { a.Verdict.Budget.Tool = "sends" }},
		{"it packs what it reads", func(a *alerts.Alert) { a.Verdict.Budget.Tool = "packs" }},
		{"it copies what it reads", func(a *alerts.Alert) { a.Verdict.Budget.Tool = "copies" }},
		{"it runs a script", func(a *alerts.Alert) { a.Verdict.Budget.Tool = "runs" }},
		{"a question of something you set up", func(a *alerts.Alert) { a.Verdict.Budget.Ask = "command" }},
		{"a command typed at a terminal (a file tool)", func(a *alerts.Alert) { a.Verdict.Typed = true }},
		{"it sent data out", func(a *alerts.Alert) { a.Process.SentTo = []string{"api.telegram.org"} }},
		{"it wrote a bait", func(a *alerts.Alert) { a.Baits[0].Access = "write" }},
		{"a script host", func(a *alerts.Alert) { a.Process.Image = tool }},
		{"unsigned", func(a *alerts.Alert) { a.Process.Signature = provenance.Result{Error: "not signed"} }},
		{"in a folder you can write to", func(a *alerts.Alert) { a.Process.Image = yours }},
	}
	if sysTool != "" {
		cases = append(cases, struct {
			name string
			edit func(a *alerts.Alert)
		}{"the distribution's yara in /usr/bin", func(a *alerts.Alert) { a.Process.Image = sysTool }})
	}
	for _, c := range cases {
		a := heldCatch(installed, valid)
		c.edit(a)
		if ScannerOffer(a) {
			t.Errorf("%s: offered", c.name)
		}
		if _, why, _ := ScannerRule(a); why == "" {
			t.Errorf("%s: a rule was saved", c.name)
		}
	}
	// The refusal before this fix, word for word, is still what a catch
	// that is neither a sweep nor a hold gets.
	b := heldCatch(installed, valid)
	b.Verdict.Budget = nil
	if why := scannerWhyNot(b); why != "it didn't go through many apps' files, as a scan does" {
		t.Fatalf("refusal: %q", why)
	}
}

// Drift guard: every mark of a verdict that refuses "This is my scanner"
// on a sweep must also be one the hold's Plain is unset for (classify's
// Verdict.ScannerDoubt, which the engine asks of the verdict a read was
// held from: engine/scanneroffer.go). Each field of the verdict is set in
// turn, by reflection, so a refusal added later to scannerWhyNot and not
// to ScannerDoubt fails here, without anyone listing it.
func TestScannerDoubtCoversEveryRefusal(t *testing.T) {
	installed, signer, _, _ := scanPlaces()
	needInstalled(t, installed)
	valid := provenance.Result{Signed: true, Valid: true, Signer: signer}
	base := scanCatch(installed, valid, "ab")
	if !ScannerOffer(base) {
		t.Fatalf("the plain sweep isn't offered: %s", scannerWhyNot(base))
	}
	vt := reflect.TypeOf(classify.Verdict{})
	checked := 0
	for i := 0; i < vt.NumField(); i++ {
		f := vt.Field(i)
		if !f.IsExported() || f.Name == "Swept" || f.Name == "Budget" {
			continue // (what makes it a sweep or a hold: not a mark against it)
		}
		a := scanCatch(installed, valid, "ab")
		if !setSome(reflect.ValueOf(&a.Verdict).Elem().Field(i)) {
			continue
		}
		why := scannerWhyNot(a)
		if why == "" {
			continue // (not a refusal on a sweep)
		}
		checked++
		if !a.Verdict.ScannerDoubt() {
			t.Errorf("Verdict.%s refuses the offer on a sweep (%q) but not at a hold: add it to classify's ScannerDoubt", f.Name, why)
		}
		// And so the hold made from it is refused.
		h := heldCatch(installed, valid)
		h.Verdict.Budget.Plain = !a.Verdict.ScannerDoubt()
		if ScannerOffer(h) {
			t.Errorf("a hold made from a verdict with %s was offered", f.Name)
		}
	}
	if checked < 15 {
		t.Fatalf("only %d refusing fields found: the guard isn't looking", checked)
	}
}

// setSome sets v to a value that isn't its zero ("x", true, 1, one
// element, a new pointee); false for a kind it leaves alone.
func setSome(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.String:
		v.SetString("x")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Ptr:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		m.SetMapIndex(reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem())
		v.Set(m)
	default:
		return false
	}
	return true
}
