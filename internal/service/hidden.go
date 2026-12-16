package service

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// keepHidden makes the files of each bait hidden or shown, as you chose
// (`aba bait hide`, the app's Baits page; see baits.KeepHidden). On every
// reload (the CLI reloads the service after saving the choice, then looks
// for the flag) and every health check (a put-back, a copy restored, a file
// manager that cleared it). Only the service changes the flag on a planted
// bait: the CLI never opens one. A bait that's no longer on your list, but
// still planted, is shown again if ABA hid it. It reports whether it saved
// a change to the state.
func (s *server) keepHidden(cfg *config.Config) (changed bool) {
	if cfg == nil {
		return false
	}
	config.UpdateState(func(st *config.State) error {
		changed = false
		for id, bs := range st.Baits {
			if st.Accounts[bs.Owner].Skipped != "" || !cfg.Protects(bs.Owner) {
				continue
			}
			spec, known := baits.SpecByID(cfg, id)
			if !known {
				spec = baits.Spec{}
			}
			ch, err := baits.KeepHidden(bs, spec, st.OwnerOf(bs, cfg.User))
			if err != nil && s.once("hide|"+id, 24*time.Hour) {
				s.log.Printf("bait %s: couldn't %s its file: %v", id, map[bool]string{true: "hide", false: "show"}[spec.Hide], err)
			}
			changed = changed || ch
		}
		if !changed {
			return errStale // nothing to write
		}
		return nil
	})
	return changed
}
