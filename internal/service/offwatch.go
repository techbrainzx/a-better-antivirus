package service

import (
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

// goingDown: the system said it's shutting down or restarting (Windows
// tells the service so; Linux is asked: see systemGoingDown).
var goingDown atomic.Bool

// shutdownKnown: this system says when it's going down (Windows through
// the service's control, Linux when asked), so a clean stop without that
// wasn't the computer's: one followed by a restart of the computer is
// still told when ABA starts again (package offwatch). macOS says nothing
// of the kind to the service.
const shutdownKnown = runtime.GOOS != "darwin"

// offStarted: how did the last run end, and closing the time off that ends
// now (package offwatch). Told once, if it was ended.
func (s *server) offStarted() {
	_, err := offwatch.ServiceStarted(false)
	if err != nil {
		s.log.Printf("noting the service's start: %v", err)
	}
}

// offStopped: the service stops cleanly (first thing: a stop that takes
// too long is cut short).
func (s *server) offStopped() {
	down := goingDown.Load() || systemGoingDown()
	if err := offwatch.ServiceStopped(down, shutdownKnown); err != nil {
		s.log.Printf("noting the service's stop: %v", err)
	}
}

// offCheck: in the health check, whether the service is still set to start
// with the computer.
func (s *server) offCheck() {
	_, err := offwatch.ServiceCheck(false)
	if err != nil {
		s.log.Printf("checking the service starts with the computer: %v", err)
	}
}

const (
	watcherLine    = "Stopped warning"
	watcherProblem = "ABA couldn't verify that it can warn you if protection stops. It will retry automatically. Open Settings > Upkeep and run Health check, or run aba doctor --fix."
)

func watcherFailed(health []config.HealthItem) bool {
	return slices.ContainsFunc(health, func(h config.HealthItem) bool { return h.Name == watcherLine && !h.OK })
}

// The scheduled check owns this line. A concurrent general health check
// must not clear it before a successful verification.
func watcherHealth(health []config.HealthItem, failed bool) []config.HealthItem {
	health = slices.DeleteFunc(health, func(h config.HealthItem) bool { return h.Name == watcherLine })
	if failed {
		health = append(health, config.HealthItem{Name: watcherLine, Detail: watcherProblem})
	}
	return health
}

// Record a loss once even if the repair takes several tries. A successful
// repair arms the next warning immediately, without waiting for another poll.
func recordWatchers(st *config.State, at time.Time, present, verified bool) string {
	if st.Off == nil {
		st.Off = &config.OffWatch{}
	}
	gone := !present && offwatch.Unwatched(st.Off, at, false)
	if verified {
		offwatch.Unwatched(st.Off, at, true)
	}
	st.Health = watcherHealth(st.Health, !verified)
	if !gone {
		return ""
	}
	if !verified {
		return watcherProblem
	}
	return "ABA verified that both checks are back in place."
}

func (s *server) watchersCheck() { s.checkWatchers(false) }

// Both periodic checks and OS notifications can trigger repairs. A failed
// installation can itself trigger more notifications on Windows.
func (s *server) checkWatchers(startup bool) {
	s.watcherMu.Lock()
	defer s.watcherMu.Unlock()
	now := time.Now()
	if now.Before(s.watcherRetry) {
		return
	}
	present, detail := watchdog.Status()
	if present && !startup && s.watcherRetry.IsZero() {
		if st, err := config.LoadState(); err == nil && st.Off != nil && st.Off.Watched && !watcherFailed(st.Health) {
			return
		}
	}

	// Startup also refreshes definitions from older releases. Ensure verifies
	// both checks after installation, even if the scheduler reported success.
	_, repairErr := watchdog.Ensure()
	verified := repairErr == nil
	if !verified {
		s.watcherRetry = time.Now().Add(30 * time.Second)
		s.log.Printf("putting back ABA's stop check: %v", repairErr)
	}
	var summary string
	if err := config.UpdateState(func(st *config.State) error {
		summary = recordWatchers(st, now, present, verified)
		return nil
	}); err != nil {
		s.log.Printf("recording ABA's stop check: %v", err)
		return
	}
	if verified {
		s.watcherRetry = time.Time{}
	}
	s.publishSoon()
	if summary == "" {
		return
	}
	s.log.Printf("ABA's stop check was missing (%s), repair verified: %t", detail, verified)
	s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "ABA found a problem with its stop warning", summary, nil)
}

// signOfLife writes the service's sign of life (every minute: package
// offwatch counts a time off from it when something ended the service), and
// takes a quick look that ABA's stop check and warning are still there:
// one taken away is put back, and told, within a minute rather than at the
// next health check. On Windows the look is the full one every minute
// (watchdog.FullEveryMinute): a task can be switched off where no file
// shows it.
func (s *server) signOfLife() {
	// (Not while the service is stuck or ending for it: the stop check then
	// sees no sign of life, and tells. Round 6; round 7: one bait event's
	// handling stuck isn't that, see liveness.go.)
	if !s.live.alive(time.Now(), offwatch.HangLimit) {
		return
	}
	if err := offwatch.WriteAlive(); err != nil {
		s.log.Printf("writing ABA's sign of life: %v", err)
	}
	if watchdog.FullEveryMinute || !watchdog.Quick() {
		s.watchersCheck()
	}
}

// watchersChanged: the system's list of scheduled tasks changed where ABA's
// stop check and warning are kept (Windows: watchdog.Watch): looked at now.
func (s *server) watchersChanged() { s.safe("ABA's own stop check (changed)", s.watchersCheck) }
