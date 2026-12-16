package service

import (
	"errors"
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
)

// refreshDecoysStart, once per version as the service starts: the decoys
// ABA planted with older fake content are planted again with today's (see
// install.RefreshDecoys: only what's still exactly as ABA left it). The
// guards on the old files are let go first and armed again on the new ones
// (reload); ABA's own removing and planting is never judged: not by the
// watch (its own process), nor by the read-time cross-check (refreshDecoys),
// so nothing here is an alert.
func (s *server) refreshDecoysStart() {
	st, err := config.LoadState()
	if err != nil || st.DecoysRefreshed == Version {
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	if !decoysStale(st, cfg) {
		config.UpdateState(func(st *config.State) error { st.DecoysRefreshed = Version; return nil })
		return
	}
	refreshed, left, err := s.refreshDecoys(cfg)
	if err != nil {
		s.log.Printf("decoys refresh: %v (tried again at the next start)", err)
		return
	}
	if len(refreshed) > 0 {
		s.log.Printf("decoys refresh: planted again with today's fake content: %s", strings.Join(refreshed, ", "))
	}
	for _, l := range left {
		s.log.Printf("decoys refresh: left as it is: %s", l)
	}
	config.UpdateState(func(st *config.State) error { st.DecoysRefreshed = Version; return nil })
}

// refreshDecoys takes the stale decoys away and plants them again, as
// ABA's own work on the baits for the read-time cross-check too
// (atimetrip.go): the new files get new times, which the watch never sees
// ABA make (its own process). Outside that, every upgrade from a version
// before the content revisions (v0.12.3 included) told a "read without
// ABA's watch seeing who" for each refreshed decoy (final Linux smoke on
// 4k). A read of a bait ABA didn't rewrite is still judged (ownLook).
func (s *server) refreshDecoys(cfg *config.Config) (refreshed, left []string, err error) {
	defer s.lookAtBaits()()
	refreshed, left, err = decoysRefresh(s, cfg)
	if err == nil && len(refreshed) > 0 {
		// The startup check was for the old files. Reload installs the
		// new watches, but only a health check verifies them and records
		// LastCheck. Ask the main loop now instead of waiting five minutes.
		s.checkSoon(0)
	}
	return refreshed, left, err
}

// decoysRefresh is the refresh itself: the guards let go, the decoys
// planted again, the guards armed again (a test stands in for it).
var decoysRefresh = func(s *server, cfg *config.Config) (refreshed, left []string, err error) {
	s.guard(nil)
	refreshed, left, err = install.RefreshDecoys(cfg)
	if rerr := s.reload(); rerr != nil {
		err = errors.Join(err, fmt.Errorf("arming the guards again: %w", rerr))
	}
	return refreshed, left, err
}

// decoysStale: any listed bait on record planted with older content.
func decoysStale(st *config.State, cfg *config.Config) bool {
	for _, b := range cfg.Baits {
		if bs := st.Baits[b.ID]; bs != nil && bs.Status != "retired" && bs.Content < baits.ContentRev(b.ID) {
			return true
		}
	}
	return false
}
