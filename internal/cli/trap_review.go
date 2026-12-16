package cli

import (
	"errors"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func reviewedTest(kind string, run func() error) error {
	cfg, err := mustConfig()
	if err != nil {
		return err
	}
	on := cfg.InstantFreeze
	start := time.Now()
	if err := config.UpdateState(func(st *config.State) error {
		if st.Testing(start) {
			return config.ErrTestBusy
		}
		st.StartTrapTest(kind, on, start)
		return nil
	}); err != nil {
		return err
	}
	err = run()
	return errors.Join(err, config.UpdateState(func(st *config.State) error {
		st.FinishTrapTest(kind, start, time.Now(), err == nil)
		return nil
	}))
}

func saveTrapSwitch(cfg *config.Config, kind string, changed bool) error {
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return config.UpdateState(func(st *config.State) error {
		st.TrapChanged(kind, time.Now())
		return nil
	})
}
