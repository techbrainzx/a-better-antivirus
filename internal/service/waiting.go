package service

import (
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
)

var plantingWaiting sync.Mutex

// plantWaiting plants the baits macOS or Windows didn't let setup plant
// (baits.Wait, issues #102, #116) as soon as it lets the service (macOS:
// once the service has Full Disk Access; Windows: unless Controlled folder
// access still blocks it; mayPlantWaiting). Asked by every health check and
// (macOS) when the service starts watching (Full Disk Access just switched
// on). It reports whether it planted any (the configuration and the baits
// were reloaded).
func (s *server) plantWaiting() bool {
	plantingWaiting.Lock()
	defer plantingWaiting.Unlock()
	s.mu.Lock()
	cfg, sec := s.cfg, s.secrets
	s.mu.Unlock()
	if cfg == nil || !cfg.Protects(cfg.User.SID) {
		return false
	}
	if !baits.PlacesLoaded() {
		return false // nothing is planted without the bait places (a waiting bait unknown without them would be dropped)
	}
	if st, err := config.LoadState(); err != nil || len(st.Waiting) == 0 || st.Accounts[cfg.User.SID].Skipped != "" || !s.mayPlantWaiting() {
		return false
	}
	var planted, failed []string
	config.UpdateState(func(st *config.State) error {
		g := baits.GenFromPersona(st.Persona)
		st.Persona = g.Persona()
		if sec != nil {
			for _, t := range sec.Beacon.Tokens {
				g.Beacon[t.Kind] = t.Data
			}
		}
		planted, failed = baits.PlantWaiting(st, cfg, g, time.Now())
		return nil
	})
	for _, f := range failed {
		s.log.Printf("a bait that waited for %s wasn't planted: %s", platform.OSName(), f)
	}
	if len(planted) == 0 {
		return false
	}
	s.log.Printf("planted the baits %s didn't let setup make: %s", platform.OSName(), strings.Join(planted, ", "))
	if err := s.reload(); err != nil {
		s.log.Printf("reload after planting waiting baits: %v", err)
	}
	return true
}
