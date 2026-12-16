package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestVerificationTick(t *testing.T) {
	now := time.Now()
	st := config.NewState()
	st.ServiceVersion = "v1.0.0"
	calls := 0
	tick := func() time.Duration {
		return verificationTick(st, st.ServiceVersion, now, func() { calls++ })
	}
	st.Pending = []config.FrozenProcess{{}}
	if tick() <= 0 || calls != 0 {
		t.Fatal("should wait during an incident")
	}
	st.Pending = nil
	if tick() <= 0 || calls != 1 {
		t.Fatal("first install didn't try")
	}
	st.Verification = map[string]config.ProtectionTest{st.ServiceVersion: {Attempted: now, Attempts: 1, Outcome: config.TestMissed}}
	if tick() <= 0 || calls != 1 {
		t.Fatal("skipped backoff")
	}
	now = now.Add(5 * time.Minute)
	if tick() <= 0 || calls != 2 {
		t.Fatal("missing retry")
	}
	st.Verification[st.ServiceVersion] = config.ProtectionTest{Passed: now, Outcome: config.TestPassed}
	if tick() != 0 || calls != 2 {
		t.Fatal("manual pass didn't stop the timer")
	}
	st.ServiceVersion = "v1.0.1"
	if tick() <= 0 || calls != 3 {
		t.Fatal("version update didn't try")
	}
	st.Verification[st.ServiceVersion] = config.ProtectionTest{Attempts: 3, Outcome: config.TestFailed}
	if tick() != 0 || calls != 3 {
		t.Fatal("automatic attempt limit ignored")
	}
}
