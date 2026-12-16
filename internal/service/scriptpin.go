package service

import (
	"errors"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// pinMu: one pin at a time.
var pinMu sync.Mutex

// PinScript is the engine's (engine.pinOld): rule, made by an older ABA
// for a script host, now remembers the script it runs (script, "" for code
// written into its command) by fingerprint sum. Only while it's still
// unpinned: a rule changed meanwhile is left as it is.
func (s *server) PinScript(rule config.IgnoreRule, script, sum string) error {
	pinMu.Lock()
	defer pinMu.Unlock()
	cfg, err := config.LoadConfig()
	if err != nil {
		return err
	}
	found := false
	for i, r := range cfg.Ignore {
		if r.SameProgram(rule) && r.ScriptSHA256 == "" {
			cfg.Ignore[i].Script, cfg.Ignore[i].ScriptSHA256 = script, sum
			found = true
		}
	}
	if !found {
		return errors.New("the rule is no longer there as it was")
	}
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	return s.reload()
}
