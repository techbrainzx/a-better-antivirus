package install

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestSetupStrict(t *testing.T) {
	first := Options{Preset: "strict"}
	got, err := setupSettings(first, nil, config.ErrNotInstalled)
	if err != nil || got.Preset != "strict" || !got.ActsBelowCritical() {
		t.Fatalf("first install: %v %v", got, err)
	}
	for _, level := range []string{"alert", "balanced", "custom", "strict"} {
		old := config.Default()
		if level == "custom" {
			old.Preset = level
			old.Responses = map[config.Tier][]config.Action{config.TierWarn: {config.ActionBlockProgram}}
		} else if err := old.ApplyPreset(level); err != nil {
			t.Fatal(err)
		}
		old.StrictCheckOwed = true
		old.Ignore = []config.IgnoreRule{{Path: "example"}}
		// Also cover settings that first appeared while setup was open.
		for _, existing := range []bool{true, false} {
			got, err := setupSettings(Options{Preset: "strict", Existing: existing}, old, nil)
			if err != nil || !reflect.DeepEqual(got, old) {
				t.Fatalf("changed %s during setup: %v", level, err)
			}
			note := keepSetupProtection(got, old)
			if (level != "strict") != strings.Contains(note, "Settings > Protection") {
				t.Fatalf("%s guidance: %q", level, note)
			}
		}
	}
	for _, tc := range []struct {
		existing bool
		err      error
	}{{false, errors.New("unreadable")}, {true, config.ErrNotInstalled}} {
		if got, err := setupSettings(Options{Preset: "strict", Existing: tc.existing}, nil, tc.err); !errors.Is(err, tc.err) || got != nil {
			t.Fatalf("treated %v as a fresh install", tc.err)
		}
	}
}

func TestSetupStrictConcurrentReview(t *testing.T) {
	draft := config.Default()
	if err := draft.ApplyPreset("strict"); err != nil {
		t.Fatal(err)
	}
	draft.StrictCheckOwed = true
	draft.Ignore = []config.IgnoreRule{{Path: "revoked"}}
	current := config.Default()
	current.Ignore = []config.IgnoreRule{{Path: "approved"}}
	draft.AutoUpdate = !current.AutoUpdate
	note := keepSetupProtection(draft, current)
	if !strings.Contains(note, "Settings > Protection") || draft.AutoUpdate == current.AutoUpdate {
		t.Fatal("missing guidance or lost unrelated setup choices")
	}
	draft.AutoUpdate = current.AutoUpdate
	if !reflect.DeepEqual(draft, current) {
		t.Fatal("setup would overwrite the latest protection level or trust decision")
	}
}
