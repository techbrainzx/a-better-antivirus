package service

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

// The recorder's line is put right once its sync ends (not 5 minutes on, at
// the next health check); other lines are left alone.
func TestMergeHealthReplacesOnlyTheNamedLines(t *testing.T) {
	health := []config.HealthItem{
		{Name: "Watching baits", OK: true, Detail: "on"},
		{Name: "Flight recorder", OK: false, Detail: "on, watching 0 of the 10 places"},
	}
	if mergeHealth(health, []config.HealthItem{{Name: "Flight recorder", OK: true, Detail: "on, watching 7 of the 7 places"}, {Name: "Network record", OK: true, Detail: "x"}}) != true {
		t.Fatal("a changed line is a change")
	}
	if len(health) != 2 || !health[1].OK || health[1].Detail != "on, watching 7 of the 7 places" || health[0].Detail != "on" {
		t.Fatalf("merged: %+v", health)
	}
	if mergeHealth(health, []config.HealthItem{{Name: "Flight recorder", OK: true, Detail: "on, watching 7 of the 7 places"}}) {
		t.Error("the same line again is no change")
	}
}

// A decoy's folder (baits and the files ABA made beside them) is no real
// app's data: the report mustn't say ABA watched "your Vivaldi" there.
func TestRealFilesLeaveOutDecoys(t *testing.T) {
	baits := map[string]bool{"/v/Local State": true, "/v/Default/Login Data": true, "/v/Default/LES/mm/000017.log": true}
	isBait := func(p string) bool { return baits[p] }
	decoy := []string{"/v/Local State", "/v/Default/Login Data", "/v/Default/LES/mm/000017.log", "/v/Default/LES/mm/LOCK"}
	made := []string{"/v"} // ABA made the decoy's folder
	if n := realFiles(decoy, isBait, made); n != 0 {
		t.Fatalf("decoy only: %d real files", n)
	}
	if n := realFiles(append(decoy, "/v/Profile 1/Cookies"), isBait, made); n != 1 {
		t.Fatalf("with a real profile: %d real files, want 1", n)
	}
}

// The spare SSH key is a bait put into your own ~/.ssh, among your real keys:
// they are still yours (the report said "your SSH keys: absent", and so
// could never say a stealer had read them).
func TestRealFilesBesideABaitInYourFolder(t *testing.T) {
	isBait := func(p string) bool { return p == "/home/u/.ssh/id_rsa.old" }
	keys := []string{"/home/u/.ssh/id_ed25519", "/home/u/.ssh/id_rsa.old"}
	if n := realFiles(keys, isBait, []string{"/home/u/.config/Electrum"}); n != 1 {
		t.Fatalf("a real key beside the spare-key bait: %d real files, want 1", n)
	}
}

// A system with no browser, wallet or key yet (a fresh Ubuntu) isn't
// "watching 0 of the 0 places", and isn't a problem.
func TestRecorderLineWithNothingToWatch(t *testing.T) {
	for _, st := range []recorder.Status{{}, {Stores: 10, Absent: 10}} {
		l := fmtRecorder(st)
		if strings.Contains(l, "0 of") || !strings.Contains(l, "nothing to watch yet") {
			t.Errorf("%+v: %q", st, l)
		}
	}
	if l := fmtRecorder(recorder.Status{Stores: 10, Absent: 3, Watched: 7}); !strings.Contains(l, "watching 7 of the 7 places") {
		t.Errorf("%q", l)
	}
}
