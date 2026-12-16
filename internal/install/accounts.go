package install

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
)

// SyncAccounts discovers local accounts without holding the state lock.
// Only the machine-wide catalog selection is shared. A custom file belongs
// to its original account and must never be replicated in another home.
func SyncAccounts(ctx context.Context, cfg *config.Config) (bool, error) {
	if cfg == nil || cfg.User.SID == "" || !baits.PlacesLoaded() {
		return false, nil
	}
	profiles, err := people.Accounts(cfg.User)
	if err != nil {
		return false, err
	}
	snapshot, err := config.LoadState()
	if err != nil {
		return false, err
	}
	changed := false
	var issues []error
	present := map[string]bool{}
	for _, p := range profiles {
		present[p.User.SID] = true
	}
	for id, old := range snapshot.Accounts {
		if !present[id] && old.Skipped != "unavailable" {
			// Home temporarily unavailable or account removed. Never
			// delete or reassign files based on a failed profile lookup.
			profiles = append(profiles, people.Profile{User: config.UserInfo{SID: id, Name: old.Name}, Skip: "unavailable"})
		}
	}
	for _, p := range profiles {
		if err := ctx.Err(); err != nil {
			return changed, err
		}
		sid := p.User.SID
		old := snapshot.Accounts[sid]
		primary := sid == cfg.User.SID
		if prev, ok := snapshot.BaitOwners[sid]; !primary && ok && p.Skip == "" && (prev.SID != sid || paths.Key(prev.Profile) != paths.Key(p.User.Profile)) {
			// The same identifier with a different home must not inherit
			// watches or allow old paths to be removed as the new user.
			p.Skip = "unavailable"
		}
		sig := accountPlan(cfg, p)
		// An account whose decoys an older version planted with older
		// content is checked again too (after an update; at the latest
		// when that person signs in), not only the one that updated. So is
		// one a build that planted baits over the first days left with some
		// still to plant (Account.Staged): they're planted now, at once.
		if upToDate(old, sig) && (primary || p.Skip != "" || !accountStale(snapshot, sid)) {
			continue
		}
		// Discover availability, collisions and browser hosts before locking.
		var plan *config.Config
		if !primary && p.Skip == "" {
			plan = profilePlan(cfg, snapshot, p.User)
		}
		// Apply the primary account's opt-out and later re-enrollment here
		// too. The settings command can return without touching live files.
		var primarySecrets *config.Secrets
		if primary && p.Skip == "" && (old.Off == cfg.Protects(sid) || old.Pending || old.Skipped != "") {
			primarySecrets, err = config.LoadSecrets()
			if err != nil {
				return changed, err
			}
		}
		err = config.UpdateState(func(st *config.State) error {
			current, err := config.LoadConfig()
			if err != nil {
				return err
			}
			if current.User.SID != cfg.User.SID || accountPlan(current, p) != sig || !reflect.DeepEqual(st.Accounts[sid], old) || !reflect.DeepEqual(st.BaitOwners[sid], snapshot.BaitOwners[sid]) {
				return errAccountChanged
			}
			if st.Accounts == nil {
				st.Accounts = map[string]config.Account{}
			}
			a := st.Accounts[sid]
			a.Name, a.Skipped, a.Plan, a.Pending = p.User.Name, p.Skip, sig, false
			a.Staged = nil // (planted just below with the rest, or in full once the account is back: see Account.Staged)
			if a.AddedAt.IsZero() {
				a.AddedAt = time.Now()
			}
			a.Off = !cfg.Protects(sid)
			if primarySecrets != nil {
				result := syncBaitsIn(st, current, primarySecrets)
				if len(result.errs) > 0 || len(result.notes) > 0 {
					a.Pending = true
					issues = append(issues, fmt.Errorf("%s: some baits could not be changed", a.Name))
				}
			}
			if plan != nil {
				if err := syncProfile(st, plan, &a); err != nil {
					a.Pending = true
					issues = append(issues, fmt.Errorf("%s: %w", p.User.Name, err))
				}
			}
			st.Accounts[sid] = a
			return nil
		})
		if errors.Is(err, errAccountChanged) {
			continue
		}
		if err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, errors.Join(issues...)
}

// upToDate: the account's baits were planted for plan sig, and nothing of
// them is still to come (Account.Staged, left by a build that planted over
// the first days).
func upToDate(old config.Account, sig string) bool {
	return old.Plan == sig && !old.Pending && len(old.Staged) == 0
}

var errAccountChanged = errors.New("account settings changed during discovery")

func accountPlan(cfg *config.Config, p people.Profile) string {
	b, _ := json.Marshal([]any{p.User.SID, p.User.Name, p.User.Profile, p.Skip, cfg.User.SID, cfg.Baits, cfg.Protects(p.User.SID)})
	key := sha256.Sum256(b)
	return hex.EncodeToString(key[:16])
}

func profilePlan(cfg *config.Config, st *config.State, u config.UserInfo) *config.Config {
	if prev, ok := st.BaitOwners[u.SID]; ok && prev.SID == u.SID && paths.Key(u.Profile) == paths.Key(prev.Profile) {
		// Keep the actual folders even if a signed-out profile lookup only
		// returned defaults. Existing files never move on sign-out.
		prev.Name = u.Name
		// Planning must leave the saved snapshot intact for the check
		// under the state lock, even when a new name has to be settled.
		prev.Names, prev.Embedded = maps.Clone(prev.Names), maps.Clone(prev.Embedded)
		u = prev
	} else {
		var variant [8]byte
		rand.Read(variant[:])
		u.Variant = hex.EncodeToString(variant[:])
	}
	plan := &config.Config{User: u}
	if !cfg.Protects(u.SID) {
		return plan
	}
	planted := map[string]bool{}
	for key, b := range st.Baits {
		if b != nil && b.Status != "retired" && b.Owner == u.SID && key == config.AccountBaitID(u.SID, b.ID) {
			planted[b.ID] = true
		}
	}
	selected := map[string]config.BaitConfig{}
	for _, b := range cfg.Baits {
		if b.Path == "" {
			selected[b.ID] = b
		}
	}
	choices := baits.Plan(u, planted)
	available := map[string]bool{}
	for _, a := range choices {
		if _, ok := selected[a.Spec.ID]; ok && (a.Available || planted[a.Spec.ID]) {
			available[a.Spec.ID] = true
		}
	}
	plan.User.DecoyBrowser = baits.ChooseHost(available)
	for _, a := range choices {
		if !available[a.Spec.ID] {
			continue
		}
		if len(a.Spec.RequiresAny) > 0 && plan.User.DecoyBrowser == "" {
			continue
		}
		placeEmbedded(plan, a.Spec, planted)
		settleNames(plan, a.Spec, planted)
		plan.Baits = append(plan.Baits, selected[a.Spec.ID])
	}
	return plan
}

// Only this account's namespaced entries participate in its reconciliation.
// Keep the primary account's identity, custom files, waiting list and setup
// choice untouched. A failed removal stays on record for the next check.
func syncProfile(st *config.State, plan *config.Config, a *config.Account) error {
	u := plan.User
	if u.SID == "" || u.Profile == "" {
		return errors.New("missing account profile")
	}
	if prev, ok := st.BaitOwners[u.SID]; ok && (prev.SID != u.SID || paths.Key(prev.Profile) != paths.Key(u.Profile)) {
		return errors.New("the account's home changed")
	}
	local := config.NewState()
	local.Persona = a.Persona
	for key, b := range st.Baits {
		if b == nil || b.Owner != u.SID {
			continue
		}
		if key == config.AccountBaitID(u.SID, b.ID) {
			local.Baits[b.ID] = b
		}
	}
	for _, b := range plan.Baits {
		if b.Path != "" || b.ID != config.CatalogBaitID(b.ID) {
			return errors.New("invalid account selection")
		}
		if prev := st.Baits[config.AccountBaitID(u.SID, b.ID)]; prev != nil && (prev.Owner != u.SID || prev.ID != b.ID) {
			return errors.New("account record collision")
		}
	}
	// Decoys planted with older content, still exactly as ABA left them,
	// are taken away here and planted again just below with today's (as
	// RefreshDecoys does for the first account); one the person changed
	// stays as it is.
	takeStale(local, plan)
	result := syncBaitsIn(local, plan, &config.Secrets{})
	a.Persona = local.Persona
	for key, b := range st.Baits {
		if b != nil && b.Owner == u.SID && key == config.AccountBaitID(u.SID, b.ID) {
			delete(st.Baits, key)
		}
	}
	for id, b := range local.Baits {
		if b != nil {
			st.Baits[config.AccountBaitID(u.SID, id)] = b
		}
	}
	if !a.Off || len(local.Baits) > 0 {
		st.RecordOwner(u)
	} else if !st.HasRecorderRules(u.SID) {
		delete(st.BaitOwners, u.SID)
	}
	if len(result.errs) > 0 {
		return errors.New(strings.Join(result.errs, "; "))
	}
	if len(result.waiting) > 0 || len(result.notes) > 0 {
		return errors.New("some baits are waiting for access to the account")
	}
	return nil
}

// promoteProfile switches the legacy unqualified keys when Setup explicitly
// selects an already covered person. Nothing is touched on disk. Custom baits
// remain tied to their original paths.
func promoteProfile(st *config.State, next config.UserInfo) error {
	previous := st.Protected
	if previous == "" || previous == next.SID || len(st.Accounts) == 0 {
		return nil
	}
	if next.SID == "" {
		return errors.New("missing primary account")
	}
	rekeyed := make(map[string]*config.BaitState, len(st.Baits))
	for key, b := range st.Baits {
		if b == nil {
			return errors.New("invalid bait record")
		}
		to := key
		if key == b.ID && b.Owner == previous && !strings.HasPrefix(key, "custom-") {
			to = config.AccountBaitID(previous, b.ID)
		}
		if key == config.AccountBaitID(next.SID, b.ID) && b.Owner == next.SID {
			to = b.ID
		}
		if _, ok := rekeyed[to]; ok {
			return errors.New("two profiles have conflicting bait records")
		}
		rekeyed[to] = b
	}
	before, after := st.Accounts[previous], st.Accounts[next.SID]
	before.Persona, st.Persona = st.Persona, after.Persona
	after.Persona = nil
	before.Plan, after.Plan = "", ""
	st.Accounts[previous], st.Accounts[next.SID] = before, after
	st.Baits = rekeyed
	return nil
}
