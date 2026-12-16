package config

import (
	"errors"
	"path/filepath"
	"runtime"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ProtectionTest keeps the last outcome separately from evidence of a pass.
// A later failure must neither erase that date nor look like another pass.
type ProtectionTest struct {
	Attempted time.Time `json:"attempted"`
	Automatic bool      `json:"automatic,omitempty"`
	Attempts  int       `json:"attempts,omitempty"` // automatic attempts only
	Outcome   string    `json:"outcome"`
	Passed    time.Time `json:"passed,omitzero"`
}

const (
	TestRunning     = "running"
	TestPassed      = "passed"
	TestFailed      = "failed"
	TestMissed      = "missed"
	TestNotFrozen   = "not-frozen"
	TestInterrupted = "interrupted"
	// TestDeferred: the run was called off before the reader was released
	// (an alert arrived, the account or session changed). It's recorded as
	// interrupted, but doesn't use up an automatic retry (E10).
	TestDeferred = "deferred"
)

var ErrTestBusy = errors.New("another safe test or incident is in progress")

func (s *State) Testing(now time.Time) bool {
	return !s.TestStarted.IsZero() && now.Sub(s.TestStarted) >= 0 && now.Sub(s.TestStarted) < 2*time.Minute
}

func (s *State) TestBusy(now time.Time) bool {
	return s.Testing(now) || s.Isolation != nil || len(s.DisabledAdapters) != 0 ||
		len(s.Pending) != 0 || len(s.Frozen) != 0
}

// An uneventful service restart never repeats a pass. Allow two retries
// after startup trouble, including an interrupted run, across restarts.
func (r ProtectionTest) Complete(now time.Time) bool {
	return (!r.Passed.IsZero() && !now.Before(r.Passed)) || r.Attempts >= 3
}

func (r ProtectionTest) Due(now time.Time) bool {
	if r.Complete(now) {
		return false
	}
	wait := 5 * time.Minute
	if r.Attempts >= 2 {
		wait = time.Hour
	}
	return r.Attempted.IsZero() || now.Before(r.Attempted) || now.Sub(r.Attempted) >= wait
}

// BeginTest and EndTest run under UpdateState. Empty version reserves the
// shared test slot for a different trap, which can't verify file protection.
func (s *State) BeginTest(version string, auto bool, now time.Time) error {
	r := s.Verification[version]
	if s.TestBusy(now) || version != "" && version != s.ServiceVersion || auto && (version == "" || !r.Due(now)) {
		return ErrTestBusy
	}
	s.TestStarted = now
	if version != "" {
		if s.Verification == nil {
			s.Verification = make(map[string]ProtectionTest)
		}
		r.Attempted, r.Automatic, r.Outcome = now, auto, TestRunning
		if auto {
			r.Attempts++
		}
		s.Verification[version] = r
	}
	return nil
}

// RecordUnfrozen reports a negative result without publishing a successful
// test alert. A late callback must never close a newer test's reservation.
func (s *State) RecordUnfrozen(version string, started time.Time) error {
	r := s.Verification[version]
	if started.IsZero() || !s.TestStarted.Equal(started) || version != s.ServiceVersion ||
		r.Automatic || !r.Attempted.Equal(started) || r.Outcome != TestRunning {
		return ErrTestBusy
	}
	r.Outcome = TestNotFrozen
	s.Verification[version] = r
	return nil
}

func (s *State) EndTest(version string, started, now time.Time, outcome string) error {
	if started.IsZero() || !s.TestStarted.Equal(started) {
		return ErrTestBusy
	}
	s.TestStarted = time.Time{}
	if version != "" {
		r := s.Verification[version]
		if !r.Attempted.Equal(started) || r.Outcome != TestRunning && r.Outcome != TestNotFrozen {
			return ErrTestBusy
		}
		if version != s.ServiceVersion || now.Before(started) || s.ServiceStarted.After(started) {
			outcome = TestInterrupted
		} else if outcome == TestDeferred {
			if r.Automatic && r.Attempts > 0 {
				r.Attempts--
			}
			outcome = TestInterrupted
		} else if r.Outcome == TestNotFrozen {
			outcome = TestNotFrozen
		}
		if outcome == TestPassed {
			r.Passed = now
		}
		r.Outcome = outcome
		s.Verification[version] = r
	}
	return nil
}

// VerificationTarget prefers the home bait. Never automatically open
// adopted files, decoy profiles, canaries or another person's data.
func (s *State) VerificationTarget(c *Config, now time.Time) string {
	who := c.User
	if who.SID == "" || who.Profile == "" || !c.Protects(who.SID) || s.ServiceStarted.IsZero() {
		return ""
	}
	// The same evidence Coverage accepts (BaitWatch, BaitArmed: E10): this
	// service run's heartbeat and file check, an enrolled account that isn't
	// pending or off, a check after enrollment. Then the narrower choice of
	// file below.
	watch := s.BaitWatch(true, now)
	if watch != "ready" {
		return ""
	}
	best := ""
	for id, b := range s.Baits {
		if !s.ActiveBait(c, b) || b.Owner != "" && b.Owner != who.SID || b.Kind != "file" || !s.BaitArmed(c, b, watch, now) {
			continue
		}
		for _, f := range b.Files {
			// An unfamiliar executable opening Desktop or Documents on
			// macOS can prompt for access. Stay directly in the home folder.
			if !f.Audit || !f.Created || !filepath.IsAbs(f.Path) || !paths.Under(f.Path, who.Profile) ||
				runtime.GOOS == "darwin" && filepath.Dir(f.Path) != who.Profile {
				continue
			}
			if CatalogBaitID(id) == "home-passwords" {
				return f.Path
			}
			if best == "" || f.Path < best {
				best = f.Path
			}
		}
	}
	return best
}
