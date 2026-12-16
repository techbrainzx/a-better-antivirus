package service

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The three kinds of stall read differently: a machine that stopped, a
// program that crowded the service out (named), and a service blocked on
// something while the machine ran on.
func TestStallReport(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 5, 27, 56, 0, time.UTC)
	before := cpuReading{at: t0, switches: 1_000_000, cpu: map[uint32]time.Duration{4: time.Minute, 100: time.Second, 200: 0, 300: time.Second}}
	at := t0.Add(994 * time.Second)
	names := map[uint32]string{4: "System", 100: "VBoxTray.exe", 200: "spin.exe", 300: "famsvc.exe"}

	stopped := stallReport(t0, before, cpuReading{at: at, switches: 1_000_000 + 994*3, cpu: before.cpu}, names, 300, "")
	if !strings.Contains(stopped, "didn't run for 994 s") || !strings.Contains(stopped, "whole machine was stopped") {
		t.Fatalf("stopped machine: %s", stopped)
	}

	busy := cpuReading{at: at, switches: 1_000_000 + 994*20_000, cpu: map[uint32]time.Duration{4: time.Minute, 100: time.Second, 200: 5 * 994 * time.Second, 300: time.Second, 400: 994 * time.Second}}
	names[400] = "late.exe"
	r := stallReport(t0, before, busy, names, 300, "")
	if !strings.Contains(r, "something was busy") || !strings.Contains(r, "spin.exe (pid 200) 5.00 CPUs") || !strings.Contains(r, "late.exe (pid 400) 1.00 CPUs") {
		t.Fatalf("busy program: %s", r)
	}
	// The whole PC paused: what the readings show ran is said as that, not
	// as busy, and not as a cause.
	if w := stallReport(t0, before, busy, names, 300, config.StallComputer); strings.Contains(w, "something was busy") || strings.Contains(w, "busiest") || !strings.Contains(w, "not a cause") {
		t.Fatalf("whole PC paused: %s", w)
	}
	if strings.Index(r, "spin.exe") > strings.Index(r, "late.exe") {
		t.Fatalf("busiest isn't first: %s", r)
	}

	quiet := cpuReading{at: at, switches: 1_000_000 + 994*5_000, cpu: map[uint32]time.Duration{4: time.Minute + time.Second, 100: time.Second, 200: 0, 300: 2 * time.Second}}
	q := stallReport(t0, before, quiet, names, 300, "")
	if !strings.Contains(q, "the service was blocked") || !strings.Contains(q, "famsvc.exe, ABA's service") {
		t.Fatalf("blocked service: %s", q)
	}

	// Threads ended meanwhile, so the sum of their switches went down
	// (round 6 printed 450480556470000640 a second): not a number to say.
	ended := cpuReading{at: at, switches: 900_000, cpu: busy.cpu}
	if e := stallReport(t0, before, ended, names, 300, ""); strings.Contains(e, "times a second") || !strings.Contains(e, "can't be counted") || !strings.Contains(e, "something was busy") {
		t.Fatalf("switches went down: %s", e)
	}

	if u := stallReport(t0, before, cpuReading{at: at}, names, 300, ""); !strings.Contains(u, "couldn't be read") {
		t.Fatalf("unreadable: %s", u)
	}
}
