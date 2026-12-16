package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// All three tests share pending-test.json. Reserve the slot under the
// machine-wide state lock, never hold that lock while waiting for a catch.
func reserveTest(version string, auto bool) (time.Time, func(string) error, error) {
	var started time.Time
	err := config.UpdateState(func(st *config.State) error {
		started = time.Now()
		if b, err := os.ReadFile(paths.TestFile()); err == nil {
			var tr engine.TestRequest
			if json.Unmarshal(b, &tr) == nil && !started.Before(tr.Since) && started.Sub(tr.Since) < 2*time.Minute {
				return config.ErrTestBusy
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		return st.BeginTest(version, auto, started)
	})
	if err != nil {
		return time.Time{}, nil, err
	}
	return started, func(outcome string) error {
		var changed bool
		err := config.UpdateState(func(st *config.State) error {
			if err := st.EndTest(version, started, time.Now(), outcome); err != nil {
				return err
			}
			changed = outcome == config.TestPassed && st.Verification[version].Outcome != config.TestPassed
			return nil
		})
		if err == nil && changed {
			return errors.New("couldn't confirm the safe test for the running service")
		}
		return err
	}, nil
}

func readerRequest(r *testReader, target string) (*engine.TestRequest, error) {
	ct, err := procinfo.LiveCreateTime(r.PID)
	if err != nil || ct == 0 {
		return nil, errors.New("couldn't identify the safe test reader")
	}
	return &engine.TestRequest{PID: r.PID, Created: ct, Target: target, Nonce: strconv.Itoa(int(r.PID)), Since: time.Now()}, nil
}

func automaticTest(ctx context.Context, register func(*engine.TestRequest), idle func() bool) (err error) {
	cfg, err := config.LoadConfig()
	if err != nil {
		return err
	}
	if cfg.InstalledAt.IsZero() || !config.PendingSettingsChange().Empty() {
		return nil
	}
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	target := st.VerificationTarget(cfg, time.Now())
	if target == "" || !automaticReady(cfg.User, target) {
		return nil
	}
	list, err := alerts.List(alerts.Window)
	if err != nil {
		return err
	}
	if _, waiting, cut := alerts.CountsOf(list, st); waiting != 0 || cut != 0 || !idle() || ctx.Err() != nil {
		return nil
	}
	reserved, finish, err := reserveTest(Version, true)
	if err != nil {
		return err
	}
	outcome := config.TestFailed
	defer func() {
		// Cancellation wins when the result arrives on the same tick or the
		// service stops while closing the reader.
		if ctx.Err() != nil {
			outcome = config.TestInterrupted
			err = ctx.Err()
		}
		err = errors.Join(err, finish(outcome))
	}()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	r, err := startBaitReader(b, target, cfg.User.SID)
	if err != nil {
		return err
	}
	defer register(nil)
	defer r.Close()
	tr, err := readerRequest(r, target)
	if err != nil {
		return err
	}
	// Launch can be slow. Check again while the reader is still gated.
	current, err := config.LoadConfig()
	if err != nil {
		return err
	}
	list, err = alerts.List(alerts.Window)
	if err != nil {
		return err
	}
	st, err = config.LoadState()
	if err != nil {
		return err
	}
	now := time.Now()
	_, waiting, cut := alerts.CountsOf(list, st)
	if ctx.Err() != nil || !idle() || waiting != 0 || cut != 0 || st.Isolation != nil || len(st.Frozen)+len(st.Pending)+len(st.DisabledAdapters) != 0 ||
		!st.TestStarted.Equal(reserved) || !st.Testing(now) || st.ServiceStarted.After(reserved) || st.ServiceVersion != Version ||
		current.User.SID != cfg.User.SID || st.VerificationTarget(current, now) != target || !config.PendingSettingsChange().Empty() ||
		!automaticReady(current.User, target) { // (the protected person's session is still there: Windows)
		// Called off before the reader was released: no pass, the last
		// pass stays, and no retry is used up (E10).
		outcome = config.TestDeferred
		return nil
	}
	result := make(chan string, 1)
	tr.Result = result
	register(tr)
	if err := r.release(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		outcome = config.TestInterrupted
	case outcome = <-result:
	case <-time.After(20 * time.Second):
		outcome = config.TestMissed
	}
	if outcome != config.TestPassed {
		return fmt.Errorf("couldn't confirm a bait freeze (%s)", outcome)
	}
	return nil
}
