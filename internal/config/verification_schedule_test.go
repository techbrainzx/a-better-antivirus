package config

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Exercise the stored state across simulated restarts, without a service,
// an installed application or a test reader.
func TestVerificationScheduleAcrossVersions(t *testing.T) {
	now := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)
	st := NewState()
	st.ServiceVersion = "v0.13.0"
	restart := func() {
		t.Helper()
		data, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		st = NewState()
		if err := json.Unmarshal(data, st); err != nil {
			t.Fatal(err)
		}
	}
	run := func(auto bool, outcome string) {
		t.Helper()
		if err := st.BeginTest(st.ServiceVersion, auto, now); err != nil {
			t.Fatal(err)
		}
		restart()
		if err := st.BeginTest(st.ServiceVersion, false, now.Add(time.Second)); !errors.Is(err, ErrTestBusy) {
			t.Fatalf("overlapping test after restart: %v", err)
		}
		if err := st.EndTest(st.ServiceVersion, now, now.Add(2*time.Second), outcome); err != nil {
			t.Fatal(err)
		}
		restart()
	}

	for _, delay := range []time.Duration{5 * time.Minute, time.Hour} {
		run(true, TestMissed)
		if st.Verification[st.ServiceVersion].Due(now.Add(delay - time.Nanosecond)) {
			t.Fatalf("automatic retry before %v", delay)
		}
		now = now.Add(delay)
	}
	run(true, TestFailed)
	now = now.Add(24 * time.Hour)
	if st.Verification[st.ServiceVersion].Due(now) {
		t.Fatal("restart reset the automatic retry budget")
	}
	run(false, TestPassed)
	last := st.Verification[st.ServiceVersion].Passed
	if !last.Equal(now.Add(2 * time.Second)) {
		t.Fatalf("manual pass recorded at %v", last)
	}
	now = now.Add(time.Minute)
	run(false, TestNotFrozen)
	if r := st.Verification[st.ServiceVersion]; r.Outcome != TestNotFrozen || !r.Passed.Equal(last) {
		t.Fatalf("latest result and last success must stay distinct: %+v", r)
	}
	now = now.Add(time.Hour)
	st.ServiceVersion = "v0.14.0"
	run(true, TestPassed)
	if st.Verification[st.ServiceVersion].Due(now.Add(24 * time.Hour)) {
		t.Fatal("a verified version should not automatically retest after restart")
	}
}

func TestVerificationReservationIdentity(t *testing.T) {
	now := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)
	const version = "v0.13.0"
	for _, scenario := range []string{"upgrade", "restart", "clock reset", "detected without freeze"} {
		t.Run(scenario, func(t *testing.T) {
			st := NewState()
			if err := st.BeginTest(version, false, now); !errors.Is(err, ErrTestBusy) {
				t.Fatal("accepted a version the service has not confirmed")
			}
			st.ServiceVersion = version
			if err := st.BeginTest(version, false, now); err != nil {
				t.Fatal(err)
			}
			end, want := now.Add(time.Second), TestInterrupted
			switch scenario {
			case "upgrade":
				st.ServiceVersion = "v0.14.0"
			case "restart":
				st.ServiceStarted = end
			case "clock reset":
				end = now.Add(-time.Minute)
			case "detected without freeze":
				if err := st.RecordUnfrozen(version, now.Add(-time.Minute)); !errors.Is(err, ErrTestBusy) {
					t.Fatal("unrelated failure changed a newer reservation")
				}
				if err := st.RecordUnfrozen(version, now); err != nil {
					t.Fatal(err)
				}
				want = TestNotFrozen
			}
			if err := st.EndTest(version, now, end, TestPassed); err != nil {
				t.Fatal(err)
			}
			if r := st.Verification[version]; r.Outcome != want || !r.Passed.IsZero() || !st.TestStarted.IsZero() {
				t.Fatalf("reservation was not safely closed: %+v", r)
			}
		})
	}
}
