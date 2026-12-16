package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSavedPreferences(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"version":4,"preset":"balanced","autoUpdate":true,"baits":[{"id":"aws"}]}`), 0o644)
	c, err := loadConfigFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.AddressDecoy || c.PoolLogin || c.Version != 4 || !c.AutoUpdate {
		t.Fatalf("%+v", c)
	}
	if Default().PoolLogin || Default().AddressDecoy {
		t.Fatal("unexpected defaults")
	}
	os.WriteFile(p, []byte(`{"version":5,"clipboardBait":true,"minerTrap":true}`), 0o644)
	if c, _ := loadConfigFrom(p); !c.AddressDecoy || !c.PoolLogin {
		t.Fatalf("%+v", c)
	}
}

// ABA's icon in the taskbar's corner is on, and opening ABA at sign-in off,
// for a new config and for one from before either setting existed (an
// upgrade): neither field is in the file then. Each one reads back as set.
func TestIconDefaults(t *testing.T) {
	if c := Default(); !c.IconOn() || c.OpenAtStartup {
		t.Fatalf("new config: tray %v, open at startup %v", c.IconOn(), c.OpenAtStartup)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"version":5,"preset":"balanced","autoUpdate":true}`), 0o644)
	c, err := loadConfigFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IconOn() || c.OpenAtStartup {
		t.Fatalf("upgraded config: tray %v, open at startup %v", c.IconOn(), c.OpenAtStartup)
	}
	c.IconOff, c.OpenAtStartup = true, true
	if err := writeJSONAtomic(p, c); err != nil {
		t.Fatal(err)
	}
	if c, _ := loadConfigFrom(p); c.IconOn() || !c.OpenAtStartup {
		t.Fatalf("read back: tray %v, open at startup %v", c.IconOn(), c.OpenAtStartup)
	}
	var none *Config
	if none.IconOn() {
		t.Fatal("no config at all: no icon")
	}
	// The icon learns it was hidden from the public status.
	if p := MakePublic(c, NewState(), "v1", 0, 0); !p.IconOff {
		t.Fatal("the public status doesn't say the icon is hidden")
	}
}

// "Alert only" has no responses at all. Read back, its empty list must stay
// empty: decoding it over the defaults merged Balanced's freeze + internet cut
// for critical readers back in (test 2026-11-30: Setup /PRESET=alert, and
// `aba preset alert`, both still froze a stealer). A config that doesn't say
// what to do at all keeps the default preset's responses.
func TestAlertOnlyStaysAlertOnlyWhenRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c := Default()
	if err := c.ApplyPreset("alert"); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(p, c); err != nil {
		t.Fatal(err)
	}
	got, err := loadConfigFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Preset != "alert" || len(got.ActionsFor(TierCritical)) != 0 || len(got.Responses) != 0 {
		t.Fatalf("alert only read back as preset %q with responses %v", got.Preset, got.Responses)
	}
	// Custom with nothing for critical: the same.
	os.WriteFile(p, []byte(`{"version":5,"preset":"custom","responses":{"warn":["alert"]}}`), 0o644)
	if got, _ := loadConfigFrom(p); len(got.Responses[TierCritical]) != 0 {
		t.Fatalf("custom without critical read back with %v", got.Responses)
	}
	// No responses in the file at all: the default preset's.
	os.WriteFile(p, []byte(`{"version":5,"preset":"balanced"}`), 0o644)
	if got, _ := loadConfigFrom(p); !Has(got.Responses[TierCritical], ActionFreeze) {
		t.Fatalf("a config without responses lost the defaults: %v", got.Responses)
	}
}

// What was frozen besides the program's own tree (what started it) is named,
// not counted as "processes it started".
func TestFreezeDoneNamesWhatWasFrozenWithIt(t *testing.T) {
	for detail, want := range map[string]string{
		"1 process frozen":   "Froze it",
		"3 processes frozen": "Froze it and 2 processes it started",
		"2 processes frozen": "Froze it and 1 process it started",
		"2 processes frozen; with it: Meeting Helper (pid 1015)":                         "Froze it; with it: Meeting Helper (pid 1015)",
		"4 processes frozen; with it: sh (pid 7), Meeting Helper (pid 1015)":             "Froze it and 1 process it started; with it: sh (pid 7), Meeting Helper (pid 1015)",
		"5 processes frozen; with it: Meeting Helper (pid 1015)":                         "Froze it and 3 processes it started; with it: Meeting Helper (pid 1015)",
		"2 processes frozen the moment it opened the bait; with it: Launcher (pid 5120)": "Froze it; with it: Launcher (pid 5120)",
		// (alerts saved before the engine said "1 process" / "2 processes")
		"1 process(es) frozen": "Froze it",
		"3 process(es) frozen": "Froze it and 2 processes it started",
		"4 process(es) frozen; with it: sh (pid 7), Meeting Helper (pid 1015)":                  "Froze it and 1 process it started; with it: sh (pid 7), Meeting Helper (pid 1015)",
		InjectorFrozen + "x.exe (pid 1); 1 process(es) frozen, the Chrome itself keeps running": "Froze the program that put its code in: x.exe (pid 1) (1 process frozen, the Chrome itself keeps running)",
		InjectorFrozen + "x.exe (pid 1); 2 process(es) frozen, the Chrome itself keeps running": "Froze the program that put its code in: x.exe (pid 1) (2 processes frozen, the Chrome itself keeps running)",
	} {
		if got := ActionFreeze.Done(detail); got != want {
			t.Errorf("Done(%q) = %q, want %q", detail, got, want)
		}
	}
}

// A catch of a program everyone shares cut only the caught processes'
// internet: said so, naming the program by its file name.
func TestOnlyCaughtCutIsSaid(t *testing.T) {
	for detail, want := range map[string]string{
		OnlyCaught + "/bin/bash": "Cut the internet of the processes it caught (not of every bash)",
		OnlyCaught + `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`: "Cut the internet of the processes it caught (not of every powershell.exe)",
		"/Users/u/Downloads/grab": "Cut its internet",
	} {
		if got := ActionBlockProgram.Done(detail); got != want {
			t.Errorf("Done(%q) = %q, want %q", detail, got, want)
		}
	}
}
