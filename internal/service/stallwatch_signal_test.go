package service

import (
	"os/exec"
	"testing"
	"testing/synctest"
	"time"
)

func TestStallWatchRequiresContinuousObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{}
		w := &s.stallWatch
		now := time.Now()
		w.cmd, w.since, w.ended = &exec.Cmd{}, now.Add(-time.Minute), make(chan struct{})
		w.late = []lateSeen{{now, 2 * time.Second}}
		saw := func() (bool, time.Duration) { return s.stallWatchSaw(now.Add(-10*time.Second), now) }
		if on, late := saw(); !on || late != 2*time.Second {
			t.Fatalf("continuous watch: %v %v", on, late)
		}
		time.AfterFunc(time.Second, func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.ended = make(chan struct{})
		})
		if on, late := saw(); on || late != 0 {
			t.Fatalf("replacement watch: %v %v", on, late)
		}
		close(w.ended)
		if on, late := saw(); on || late != 0 {
			t.Fatalf("ended watch: %v %v", on, late)
		}
	})
}
