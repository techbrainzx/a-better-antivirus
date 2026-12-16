package cli

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"

	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// fakeRestart stands in for the system: what's there, and a log of what
// was done.
type fakeRestart struct {
	startable  error
	watched    bool
	ensureErr  error
	startFails int // the first this many starts fail
	did        []string
}

func (f *fakeRestart) install(t *testing.T) {
	saved := []any{rsStatus, rsStartable, rsWatched, rsEnsure, rsStop, rsStart, rsWait, rsRecord}
	t.Cleanup(func() {
		rsStatus = saved[0].(func() (svcctl.State, error))
		rsStartable = saved[1].(func() error)
		rsWatched = saved[2].(func() (bool, string))
		rsEnsure = saved[3].(func() (bool, error))
		rsStop = saved[4].(func() error)
		rsStart = saved[5].(func() error)
		rsWait = saved[6].(func(time.Duration))
		rsRecord = saved[7].(func(bool) (*config.OffGap, error))
	})
	rsStatus = func() (svcctl.State, error) { return svcctl.Running, nil }
	rsStartable = func() error { return f.startable }
	rsWatched = func() (bool, string) { return f.watched, "the stop check's task is missing" }
	rsEnsure = func() (bool, error) { f.did = append(f.did, "put back"); return true, f.ensureErr }
	rsStop = func() error { f.did = append(f.did, "stop"); return nil }
	rsStart = func() error {
		f.did = append(f.did, "start")
		if f.startFails > 0 {
			f.startFails--
			return errors.New("the service is disabled")
		}
		return nil
	}
	rsWait = func(time.Duration) {}
	rsRecord = func(bool) (*config.OffGap, error) { f.did = append(f.did, "record"); return nil, nil }
}

func TestServiceRestart(t *testing.T) {
	t.Run("all well", func(t *testing.T) {
		f := &fakeRestart{watched: true}
		f.install(t)
		var out bytes.Buffer
		if err := restartService(&out); err != nil || strings.Join(f.did, ",") != "stop,start" {
			t.Fatalf("%v %v", err, f.did)
		}
	})
	t.Run("set not to start: refused, nothing stopped", func(t *testing.T) {
		f := &fakeRestart{watched: true, startable: errors.New("it is set to Disabled in Windows' services")}
		f.install(t)
		err := restartService(&bytes.Buffer{})
		if err == nil || len(f.did) != 0 || !strings.Contains(err.Error(), "Nothing was stopped") || !strings.Contains(err.Error(), "Disabled") || strings.Contains(err.Error(), "still protecting") {
			t.Fatalf("%v %v", err, f.did)
		}
	})
	t.Run("stop check missing: put back first", func(t *testing.T) {
		f := &fakeRestart{}
		f.install(t)
		var out bytes.Buffer
		if err := restartService(&out); err != nil || strings.Join(f.did, ",") != "put back,stop,start" || !strings.Contains(out.String(), "put back first") {
			t.Fatalf("%v %v %q", err, f.did, out.String())
		}
	})
	t.Run("stop check can't be put back: refused", func(t *testing.T) {
		f := &fakeRestart{ensureErr: errors.New("access denied")}
		f.install(t)
		if err := restartService(&bytes.Buffer{}); err == nil || strings.Join(f.did, ",") != "put back" {
			t.Fatalf("%v %v", err, f.did)
		}
	})
	t.Run("start fails once: tried again", func(t *testing.T) {
		f := &fakeRestart{watched: true, startFails: 1}
		f.install(t)
		var out bytes.Buffer
		if err := restartService(&out); err != nil || strings.Join(f.did, ",") != "stop,start,start" || !strings.Contains(out.String(), "trying again") {
			t.Fatalf("%v %v", err, f.did)
		}
	})
	t.Run("never starts: warn and record the stop", func(t *testing.T) {
		f := &fakeRestart{watched: true, startFails: 99}
		f.install(t)
		err := restartService(&bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "IS NOT PROTECTING") ||
			strings.Join(f.did, ",") != "stop,start,start,start,start,record" {
			t.Fatalf("%v %v", err, f.did)
		}
	})
}

func TestRestartRetrySchedule(t *testing.T) {
	for _, tc := range []struct {
		failures int
		waits    []time.Duration
	}{
		{0, nil},
		{1, []time.Duration{3 * time.Second}},
		{4, []time.Duration{3 * time.Second, 10 * time.Second, 20 * time.Second}},
	} {
		var waits []time.Duration
		f := &fakeRestart{watched: true, startFails: tc.failures}
		f.install(t)
		rsWait = func(d time.Duration) { waits = append(waits, d) }
		err := restartService(&bytes.Buffer{})
		if !slices.Equal(waits, tc.waits) || (err != nil) != (tc.failures == 4) || slices.Contains(f.did, "record") != (tc.failures == 4) {
			t.Fatalf("after %d failures, waits %v actions %v err %v", tc.failures, waits, f.did, err)
		}
	}
}
