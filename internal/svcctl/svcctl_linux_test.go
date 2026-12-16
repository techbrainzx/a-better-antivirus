package svcctl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `aba doctor` shows the program the unit runs: the one ABA wrote there.
func TestProgramOfTheUnit(t *testing.T) {
	exe := "/usr/lib/file access monitor/famsvc"
	if got, err := execStart(unitText(exe)); err != nil || got != exe {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := execStart("[Unit]\nDescription=x\n"); err == nil {
		t.Fatal("a unit with no ExecStart")
	}
}

// An update refreshes an outdated service unit once.
func TestUpdateBringsTheUnitUpToDate(t *testing.T) {
	f := filepath.Join(t.TempDir(), "aba.service")
	exe := "/usr/lib/aba/aba-service"
	old := strings.Replace(unitText(exe), "WatchdogSec=20\n", "", 1)
	if old == unitText(exe) {
		t.Fatal("the unit has no WatchdogSec line")
	}
	os.WriteFile(f, []byte(old), 0o644)
	reloads := 0
	reload := func() error { reloads++; return nil }
	if changed, err := refreshUnitAt(f, exe, reload); !changed || err != nil || reloads != 1 {
		t.Fatalf("old unit: %v %v %d", changed, err, reloads)
	}
	b, _ := os.ReadFile(f)
	if !strings.Contains(string(b), "\nWatchdogSec=20\n") {
		t.Fatalf("not brought up to date:\n%s", b)
	}
	if changed, _ := refreshUnitAt(f, exe, reload); changed || reloads != 1 {
		t.Fatal("an up-to-date unit rewritten")
	}
}

// Round 7: the unit notes why each run ended, as systemd says it (for a
// restart by its own watchdog), with "$$" so that systemd leaves the
// shell its variable.
func TestUnitNotesWhyTheRunEnded(t *testing.T) {
	u := unitText("/usr/lib/aba/famsvc")
	if !strings.Contains(u, `ExecStopPost=-/bin/sh -c 'echo "$$SERVICE_RESULT" > `+LastEndFile+`'`) {
		t.Fatalf("unit:\n%s", u)
	}
}
