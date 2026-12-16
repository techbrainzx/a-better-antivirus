package ui

import (
	"io"
	"testing"
	"time"

	"github.com/charmbracelet/huh"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
)

// Keys as a terminal sends them.
const (
	enter = "\r"
	down  = "\x1b[B"
	esc   = "\x1b"
)

func wizardInput() WizardInput {
	u := config.UserInfo{Name: `PC\bob`, Profile: `C:\Users\bob`, Desktop: `C:\Users\bob\Desktop`, Documents: `C:\Users\bob\Documents`,
		Downloads: `C:\Users\bob\Downloads`, LocalAppData: `C:\Users\bob\AppData\Local`, RoamingAppData: `C:\Users\bob\AppData\Roaming`}
	plan := baits.Plan(u, nil)
	for i := range plan {
		plan[i].Available = true
	}
	return WizardInput{User: u, Plan: plan}
}

// drive runs the real setup form, typing keys one at a time the way a person
// would (each key waits for the screen to settle), and returns its result.
func drive(t *testing.T, in WizardInput, keys ...string) (install.Options, bool, error) {
	t.Helper()
	w := newWizard(in)
	r, wr := io.Pipe()
	f := w.form.WithInput(r).WithOutput(io.Discard)
	errc := make(chan error, 1)
	go func() { errc <- f.Run() }()
	go func() {
		for _, k := range keys {
			time.Sleep(120 * time.Millisecond)
			if _, err := wr.Write([]byte(k)); err != nil {
				return
			}
		}
	}()
	select {
	case err := <-errc:
		wr.Close()
		if err == huh.ErrUserAborted {
			return install.Options{}, false, nil
		}
		if err != nil {
			return install.Options{}, false, err
		}
		o, ok := w.finish()
		return o, ok, nil
	case <-time.After(time.Duration(len(keys))*120*time.Millisecond + 5*time.Second):
		wr.Close()
		t.Fatalf("setup didn't finish after %d keys (stuck on a screen?)", len(keys))
		return install.Options{}, false, nil
	}
}

func TestSetupRecommendedJustEnter(t *testing.T) {
	o, ok, err := drive(t, wizardInput(), enter, enter, enter)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if o.Preset != "balanced" || !o.AutoUpdate || !o.CleanRecent {
		t.Fatalf("recommended defaults: %+v", o)
	}
	want := 0
	for _, a := range wizardInput().Plan {
		if a.Spec.Default {
			want++
		}
	}
	if len(o.Baits) != want {
		t.Fatalf("baits: got %d, want the %d recommended", len(o.Baits), want)
	}
}

func TestSetupCustomizeStrict(t *testing.T) {
	o, ok, err := drive(t, wizardInput(), down, enter, enter, down, enter, enter, enter, enter)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if o.Preset != "strict" || !o.AutoUpdate {
		t.Fatalf("strict: %+v", o)
	}
}

func TestSetupCancelAtReview(t *testing.T) {
	_, ok, err := drive(t, wizardInput(), enter, enter, "n")
	if err != nil || ok {
		t.Fatalf("Cancel must not install: ok=%v err=%v", ok, err)
	}
}

func TestSetupEscapeQuits(t *testing.T) {
	_, ok, err := drive(t, wizardInput(), "\x03")
	if err != nil || ok {
		t.Fatalf("ctrl+c must not install: ok=%v err=%v", ok, err)
	}
}

func TestSetupRerunKeepSettings(t *testing.T) {
	in := wizardInput()
	ex := config.Default()
	ex.ApplyPreset("strict")
	ex.AutoUpdate = false
	ex.Version = config.CurrentConfigVersion
	ex.Baits = []config.BaitConfig{{ID: "desktop-passwords"}, {ID: "discord"}, {ID: "custom-1234", Path: `D:\secret.txt`}}
	in.Existing = ex
	// Keep my settings → review → Apply.
	o, ok, err := drive(t, in, enter, enter)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if o.Preset != "strict" || o.AutoUpdate || len(o.CustomBaits) != 1 || len(o.Baits) != 2 {
		t.Fatalf("keep must keep everything: %+v", o)
	}
}

func TestKeepOptionsChangesNothing(t *testing.T) {
	in := wizardInput()
	ex := config.Default()
	ex.ApplyPreset("strict")
	ex.AutoUpdate = false
	ex.CleanRecent = false
	ex.Version = config.CurrentConfigVersion
	ex.Baits = []config.BaitConfig{{ID: "desktop-passwords"}, {ID: "discord"}, {ID: "custom-1234", Path: `D:\secret.txt`}}
	in.Existing = ex

	o := KeepOptions(in)
	if o.Preset != "strict" || o.AutoUpdate || o.CleanRecent {
		t.Fatalf("settings changed: %+v", o)
	}
	if len(o.Baits) != 2 || len(o.CustomBaits) != 1 || o.CustomBaits[0] != `D:\secret.txt` {
		t.Fatalf("baits changed: %v + %v", o.Baits, o.CustomBaits)
	}
}

// An install from before automatic updates existed was never asked about
// them. The guided setup asks; a setup with no questions leaves them off.
func TestKeepOptionsDoesNotTurnOnUpdatesUnasked(t *testing.T) {
	in := wizardInput()
	ex := config.Default()
	ex.Version = 1
	ex.AutoUpdate = false
	ex.Baits = []config.BaitConfig{{ID: "desktop-passwords"}}
	in.Existing = ex
	if o := KeepOptions(in); o.AutoUpdate {
		t.Fatal("automatic updates were switched on without asking")
	}
}
