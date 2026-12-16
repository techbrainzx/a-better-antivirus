package config

import "time"

// RecordUpdateCheck replaces the previous offer, even on a failed check.
// Install recovery and the date of the last install are independent.
func (s *State) RecordUpdateCheck(latest, result string, at time.Time) {
	if s.Update == nil {
		s.Update = &UpdateStatus{}
	}
	s.Update.Latest = latest
	s.Update.LastResult = result
	s.Update.LastCheck = at
}
