package service

import (
	"context"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Session notifications may arrive together. One worker outside the access
// loop discovers and plants. Only the main loop swaps the live watches.
func (s *server) checkAccounts() {
	select {
	case s.accountKick <- struct{}{}:
	default:
	}
}

func (s *server) accountLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.accountKick:
			s.safe("account discovery", func() {
				cfg, err := config.LoadConfig()
				if err != nil {
					s.log.Printf("reading account settings: %v", err)
					return
				}
				changed, err := install.SyncAccounts(ctx, cfg)
				if err != nil && ctx.Err() == nil {
					s.log.Printf("checking protected accounts: %v", err)
				}
				if changed {
					select {
					case s.accountReady <- struct{}{}:
					default:
					}
				}
			})
		}
	}
}

// A real store belongs to the owner of the profile. Don't suppress another
// person's genuine store just because the first person has a decoy there.
func accountStores(cfg *config.Config, st *config.State) []baits.Store {
	var stores []baits.Store
	seen := map[string]bool{}
	users := st.ProtectedUsers(cfg)
	for _, u := range users {
		key := paths.Key(u.Profile)
		if seen[key] {
			continue
		}
		seen[key] = true
		planted := map[string]bool{}
		for id, b := range st.Baits {
			if b != nil && b.Status != "retired" && st.OwnerOf(b, cfg.User).SID == u.SID {
				planted[config.CatalogBaitID(id)] = true
			}
		}
		for _, store := range baits.RealStores(u, planted) {
			if u.SID != cfg.User.SID {
				store.ID = config.AccountBaitID(u.SID, store.ID)
			}
			stores = append(stores, store)
		}
	}
	return stores
}
