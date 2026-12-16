package config

import "time"

// ProtectionEvent holds only a timestamp and a fixed event type. Gap
// durations and wake/sleep accounting stay in OffWatch, the single source
// of truth for interruptions. Never store log lines or error text here.
type ProtectionEvent struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
}

const (
	ServiceStart        = "started"
	UpdateInstalled     = "updated"
	UpdateFailed        = "failed"
	MaxProtectionEvents = 64
)

// RecordProtection runs inside the state write already made by the service
// or installer. The service and updater can both observe the same install.
func (s *State) RecordProtection(kind string, at time.Time) {
	if at.IsZero() {
		return
	}
	switch kind {
	case ServiceStart, UpdateInstalled, UpdateFailed:
	default:
		return
	}
	cutoff := at.Add(-14 * 24 * time.Hour)
	history := s.ProtectionEvents[:0]
	for _, e := range s.ProtectionEvents {
		if !e.At.Before(cutoff) && !e.At.After(at) {
			history = append(history, e)
		}
	}
	if len(history) >= MaxProtectionEvents {
		history = history[len(history)-MaxProtectionEvents+1:]
	}
	s.ProtectionEvents = append(history, ProtectionEvent{At: at, Kind: kind})
}

// RecordInstall avoids counting a single successful installation twice
// when the new service and the updater both record its version.
func (s *State) RecordInstall(version string, at time.Time) {
	if s.Update == nil {
		s.Update = &UpdateStatus{}
	}
	if s.Update.UpdatedTo != version || s.Update.UpdatedAt.IsZero() || s.Update.Failed || at.Sub(s.Update.UpdatedAt) >= time.Hour {
		s.RecordProtection(UpdateInstalled, at)
	}
	s.Update.UpdatedTo = version
	s.Update.UpdatedAt = at
	s.Update.Failed = false
	s.Update.Restored, s.Update.FailedAt = false, time.Time{}
}

func (s *State) RecordUpdateFailure(at time.Time) {
	if s.Update == nil {
		s.Update = &UpdateStatus{}
	}
	s.Update.Failed = true
	s.Update.Restored, s.Update.FailedAt = false, at
	s.RecordProtection(UpdateFailed, at)
}
