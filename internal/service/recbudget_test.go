package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// One program working in a folder all day uses up only its own budget
// there: another program's opens of the same folder, and its own opens of
// another folder, are counted apart.
func TestRecBudgetIsPerFolderAndProgram(t *testing.T) {
	rc := recCounts{}
	now := time.Now()
	dir := `C:\Users\a\AppData\Local\Google\Chrome\User Data\Default`
	for i := 0; i < recBudget-1; i++ {
		if rc.note(dir, `C:\Program Files\Backup\backup.exe`, now) {
			t.Fatalf("budget used up after %d opens", i+1)
		}
		if rc.note(dir, `C:\Users\a\Downloads\tool.exe`, now) {
			t.Fatalf("another program's opens used up its budget after %d", i+1)
		}
		if rc.note(`C:\elsewhere`, `C:\Program Files\Backup\backup.exe`, now) {
			t.Fatalf("another folder's opens used up the budget after %d", i+1)
		}
	}
	if !rc.note(dir, `C:\PROGRAM FILES\Backup\BACKUP.EXE`, now) {
		t.Fatal("the program's own budget there wasn't used up at recBudget opens (case of the path aside)")
	}
	if rc.note(dir, `C:\Program Files\Backup\backup.exe`, now) {
		t.Fatal("used up twice in one hour")
	}
	if !rc.note(dir, `C:\Users\a\Downloads\tool.exe`, now) {
		t.Fatal("the second program's budget wasn't its own")
	}
	// The next hour starts over.
	later := now.Add(time.Hour + time.Second)
	for i := 0; i < recBudget-1; i++ {
		rc.note(dir, `C:\Program Files\Backup\backup.exe`, later)
	}
	if !rc.note(dir, `C:\Program Files\Backup\backup.exe`, later) {
		t.Fatal("a new hour didn't start a new budget")
	}
}

// The counts can't grow without end: past recKeep, hours that are over go.
func TestRecBudgetForgetsOldHours(t *testing.T) {
	rc := recCounts{}
	now := time.Now()
	for i := 0; i < 3*recKeep; i++ {
		rc.note("d", string(rune('a'+i%26))+time.Duration(i).String(), now.Add(time.Duration(i)*2*time.Hour))
	}
	if len(rc) > recKeep {
		t.Fatalf("%d counts kept, want at most %d", len(rc), recKeep)
	}
}

// Only a program something vouches for switches a watch off by being busy;
// one nothing vouches for is reported and the watch stays; one whose
// signature couldn't be looked at just now leaves things as they are.
func TestRecVerdict(t *testing.T) {
	for _, c := range []struct {
		name string
		sig  provenance.Result
		want int
	}{
		{"signed browser", provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}, recOff},
		{"Store app", provenance.Result{Package: "Microsoft.Something_1.0_x64__8wekyb3d8bbwe"}, recOff},
		{"unsigned", provenance.Result{}, recFlood},
		{"bad signature", provenance.Result{Signed: true}, recFlood},
		{"file kept from ABA", provenance.Result{Error: "in use"}, recFlood},
		{"ABA busy", provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBusy}, recWait},
	} {
		if got := recVerdict(c.sig); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
