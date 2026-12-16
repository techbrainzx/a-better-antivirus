package classify

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// fakeFloor is ABA's record of what it saw run, made up: how long ago it
// first saw each file run (absent: never, so just now), by signer for a
// signed one ("path|signer").
type fakeFloor struct{ seen map[string]time.Duration }

func (f fakeFloor) Unsigned(p string) time.Time {
	if d, ok := f.seen[p]; ok {
		return timeNow().Add(-d)
	}
	return timeNow()
}

func (f fakeFloor) Signed(p, signer string) time.Time {
	if d, ok := f.seen[p+"|"+signer]; ok {
		return timeNow().Add(-d)
	}
	return timeNow()
}

// withFloor sets the record for one test.
func withFloor(t *testing.T, seen map[string]time.Duration) {
	t.Helper()
	t.Cleanup(SetFloor(fakeFloor{seen}))
}

// Arrival: the later of the file's times and ABA's first sight; a time
// that can't be read stays not known; no record, the file's times.
func TestArrivalFloor(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	old := timeNow
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = old })
	t.Cleanup(SetFloor(nil))
	threeYears := now.Add(-3 * 365 * 24 * time.Hour)
	const p = "/opt/x/x"
	if got := Arrival(p, provenance.Result{}, threeYears); !got.Equal(threeYears) {
		t.Fatalf("no record: %v", got)
	}
	withFloor(t, map[string]time.Duration{p: 8 * 24 * time.Hour, p + "|Vendor": 30 * 24 * time.Hour})
	if got := Arrival(p, provenance.Result{}, threeYears); !got.Equal(now.Add(-8 * 24 * time.Hour)) {
		t.Fatalf("seen run 8 days, stamped 3 years: %v", got)
	}
	if got := Arrival(p, provenance.Result{}, now.Add(-time.Hour)); !got.Equal(now.Add(-time.Hour)) {
		t.Fatalf("stamped an hour ago: %v", got)
	}
	if got := Arrival("/opt/y/y", provenance.Result{}, threeYears); !got.Equal(now) {
		t.Fatalf("never seen run: %v", got)
	}
	if got := Arrival(p, provenance.Result{Valid: true, Signer: "Vendor"}, threeYears); !got.Equal(now.Add(-30 * 24 * time.Hour)) {
		t.Fatalf("signed, by its signer: %v", got)
	}
	if got := Arrival(p, provenance.Result{}, time.Time{}); !got.IsZero() {
		t.Fatalf("not known stays not known: %v", got)
	}
}
