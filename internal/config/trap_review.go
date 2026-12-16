package config

import "time"

// Dates and outcomes only. These tests share a reservation with the automatic
// check but a successful test of one detector says nothing about another.
type TrapTest struct {
	Attempted     time.Time `json:"attempted,omitzero"`
	Passed        time.Time `json:"passed,omitzero"`
	Changed       time.Time `json:"changed,omitzero"`
	Outcome       string    `json:"outcome,omitempty"`
	Version       string    `json:"version,omitempty"`
	PassedVersion string    `json:"passedVersion,omitempty"`
	Enabled       bool      `json:"enabled"`
}

func (s *State) StartTrapTest(kind string, enabled bool, at time.Time) {
	if s.TrapTests == nil {
		s.TrapTests = make(map[string]TrapTest)
	}
	r := s.TrapTests[kind]
	r.Attempted, r.Enabled, r.Version, r.Outcome = at, enabled, s.ServiceVersion, TestRunning
	s.TrapTests[kind] = r
}

func (s *State) FinishTrapTest(kind string, start, at time.Time, ok bool) {
	r := s.TrapTests[kind]
	if !r.Attempted.Equal(start) || r.Outcome != TestRunning {
		return
	}
	switch {
	case at.Before(start) || s.ServiceVersion != r.Version || s.ServiceStarted.After(start) || !r.Changed.Before(start):
		r.Outcome = TestInterrupted
	case ok:
		r.Outcome, r.Passed, r.PassedVersion = TestPassed, at, r.Version
	default:
		r.Outcome = TestFailed
	}
	s.TrapTests[kind] = r
}

func (s *State) TrapChanged(kind string, at time.Time) {
	if r, ok := s.TrapTests[kind]; ok {
		r.Changed = at
		s.TrapTests[kind] = r
	}
}
