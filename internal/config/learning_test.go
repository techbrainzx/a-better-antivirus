package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Learning mode was removed: a config file from before still loads, its end
// date is dropped on the next save, and a PC that was still learning on
// Strict owes the Strict check once.
func TestOldLearningModeConfig(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	defer func(f func() time.Time) { timeNow = f }(timeNow)
	timeNow = func() time.Time { return now }

	cases := []struct {
		name, preset, responses string
		until                   time.Time
		owed                    bool
	}{
		{"strict, still learning", "strict", `{"warn":["freeze"],"critical":["freeze","block-program","isolate"]}`, now.Add(48 * time.Hour), true},
		{"strict, learning over", "strict", `{"warn":["freeze"],"critical":["freeze","block-program","isolate"]}`, now.Add(-time.Hour), false},
		{"balanced, still learning (it changed nothing)", "balanced", `{"critical":["freeze","block-program"]}`, now.Add(48 * time.Hour), false},
		{"custom like strict, still learning", "custom", `{"warn":["block-program"]}`, now.Add(time.Hour), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.json")
			body := `{"version":5,"preset":"` + c.preset + `","responses":` + c.responses + `,"learningUntil":"` + c.until.Format(time.RFC3339) + `","ignore":[]}`
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfigFrom(p)
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.FromLearningMode() || cfg.StrictCheckOwed != c.owed || cfg.Preset != c.preset {
				t.Fatalf("from learning %v, owed %v (want %v), preset %q", cfg.FromLearningMode(), cfg.StrictCheckOwed, c.owed, cfg.Preset)
			}
			// Responses are the file's own, whatever the date said.
			if c.preset == "strict" && !Has(cfg.ActionsFor(TierWarn), ActionFreeze) {
				t.Fatalf("strict without its freeze: %v", cfg.Responses)
			}
			if err := writeJSONAtomic(p, cfg); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "learning") {
				t.Fatalf("learningUntil kept on save: %s", b)
			}
			again, err := loadConfigFrom(p)
			if err != nil {
				t.Fatal(err)
			}
			// Saved once, the check is owed until something clears it, and
			// only then: the date is gone, so it isn't owed a second time.
			if again.FromLearningMode() || again.StrictCheckOwed != c.owed {
				t.Fatalf("reloaded: from learning %v, owed %v", again.FromLearningMode(), again.StrictCheckOwed)
			}
			again.StrictCheckOwed = false
			writeJSONAtomic(p, again)
			if last, _ := loadConfigFrom(p); last.StrictCheckOwed {
				t.Fatal("the Strict check came back after it was cleared")
			}
		})
	}

	// A config from after learning mode: nothing owed.
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"version":5,"preset":"strict","responses":{"warn":["freeze"]}}`), 0o644)
	if cfg, _ := loadConfigFrom(p); cfg.FromLearningMode() || cfg.StrictCheckOwed {
		t.Fatalf("new config: %+v", cfg)
	}
}
