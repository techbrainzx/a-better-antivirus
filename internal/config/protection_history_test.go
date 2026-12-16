package config

import (
	"testing"
	"time"
)

func TestProtectionHistory(t *testing.T) {
	var s State
	at := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	s.RecordProtection(ServiceStart, at.Add(-15*24*time.Hour))
	s.RecordUpdateFailure(at)
	if !s.Update.Failed || len(s.ProtectionEvents) != 1 {
		t.Fatal(s)
	}
	s.RecordInstall("v1.2.3", at.Add(time.Minute))
	s.RecordInstall("v1.2.3", at.Add(2*time.Minute))
	s.RecordProtection("unknown", at.Add(3*time.Minute))
	if s.Update.Failed || len(s.ProtectionEvents) != 2 || s.ProtectionEvents[1].Kind != UpdateInstalled {
		t.Fatal(s)
	}
	for i := 0; i < 100; i++ {
		s.RecordProtection(ServiceStart, at.Add(time.Duration(i+3)*time.Minute))
	}
	if len(s.ProtectionEvents) != MaxProtectionEvents || !s.ProtectionEvents[0].At.Equal(at.Add(39*time.Minute)) {
		t.Fatal(s.ProtectionEvents)
	}
}

func TestRecoverySurvivesAChannelCheck(t *testing.T) {
	at := time.Unix(1234, 0)
	var s State
	s.RecordUpdateFailure(at)
	s.Update.Restored = true
	s.RecordUpdateCheck("", "", at.Add(time.Minute))
	if !s.Update.Restored || !s.Update.FailedAt.Equal(at) {
		t.Fatal("lost rollback result")
	}
	s.RecordUpdateFailure(at.Add(2 * time.Minute))
	if s.Update.Restored {
		t.Fatal("old rollback result carried forward")
	}
	s.RecordInstall("v1.2.3", at.Add(3*time.Minute))
	if !s.Update.FailedAt.IsZero() || s.Update.Failed || s.Update.UpdatedTo != "v1.2.3" {
		t.Fatal(s.Update)
	}
}
