package offwatch

import (
	"errors"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

func TestObservationKeepsDisabledUntilConfirmed(t *testing.T) {
	s, w := started(t)
	failure := errors.New("no startup setting")
	observe := func(on bool, err error) error {
		svc, enabled, err := observation(svcctl.Running, func() (bool, error) { return on, err })
		if err == nil {
			Check(w, s.now(), svc, enabled)
		}
		return err
	}
	observe(false, nil)
	first := w.Disabled
	s.pass(quietFor + time.Second)
	if err := observe(true, failure); !errors.Is(err, failure) {
		t.Fatalf("lost query error: %v", err)
	}
	observe(false, nil)
	if first.IsZero() || !w.Disabled.Equal(first) || len(w.Gaps) != 1 {
		t.Fatalf("duplicate warning: %+v", w)
	}
	observe(true, nil)
	if !w.Disabled.IsZero() {
		t.Fatal("confirmed recovery left a warning")
	}
	observe(false, nil)
	if len(w.Gaps) != 2 {
		t.Fatal("new change wasn't recorded")
	}
}

func TestObservationNeedsNoStartupSettingAfterStop(t *testing.T) {
	for _, tt := range []struct {
		state svcctl.State
		want  Service
	}{{svcctl.Stopped, NotRunning}, {svcctl.NotInstalled, Removed}, {svcctl.Unknown, 0}} {
		got, _, err := observation(tt.state, func() (bool, error) { t.Fatal("unexpected query"); return false, nil })
		if got != tt.want || (err != nil) != (tt.state == svcctl.Unknown) {
			t.Errorf("%s: %v, %v", tt.state, got, err)
		}
	}
}
