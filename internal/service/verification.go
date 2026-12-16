package service

import (
	"context"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

// The CLI owns the native test reader. Only installed service runs register
// it, never a foreground run or a development build.
var AutomaticTest func(context.Context, func(*engine.TestRequest), func() bool) error

func (s *server) verificationLoop(ctx context.Context) {
	if AutomaticTest == nil || !update.Updatable(Version) || !paths.Same(s.selfExe, paths.InstalledService()) {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-s.listening:
	}
	scheduled(ctx, time.Minute, func() time.Duration {
		st, err := config.LoadState()
		if err != nil {
			return time.Minute
		}
		return verificationTick(st, Version, time.Now(), func() {
			if ctx.Err() == nil && s.testIdle() {
				if err := AutomaticTest(ctx, s.verification.Store, s.testIdle); err != nil {
					s.log.Printf("automatic safe test: %v", err)
				}
			}
		})
	})
}

// Read durable state each time, including a manual pass while waiting.
// A busy or unready machine consumes no attempts.
func verificationTick(st *config.State, version string, now time.Time, run func()) time.Duration {
	r := st.Verification[version]
	if r.Complete(now) {
		return 0
	}
	if st.ServiceVersion == version && !st.TestBusy(now) && r.Due(now) {
		run()
	}
	return time.Minute
}

func (s *server) testIdle() bool {
	d := s.events.Load()
	if d == nil || len(s.accesses) > 0 || s.PendingTest() != nil {
		return false
	}
	s.holds.mu.Lock()
	deciding := len(s.holds.m) != 0
	s.holds.mu.Unlock()
	if deciding {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queues) == 0
}
