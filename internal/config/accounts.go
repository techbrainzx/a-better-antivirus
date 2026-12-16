package config

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

// Account keeps the service's discovery result. The profile and the names
// it settled live in BaitOwners, as on single-account installs.
type Account struct {
	Name    string            `json:"name"`
	Skipped string            `json:"skipped,omitempty"`
	AddedAt time.Time         `json:"addedAt,omitzero"`
	Persona map[string]string `json:"persona,omitempty"`
	Plan    string            `json:"plan,omitempty"`
	Pending bool              `json:"pending,omitempty"`
	Off     bool              `json:"off,omitempty"`
	// Staged is only read: the baits a test build that planted them over
	// the first days (December 2026) hadn't planted for this account yet.
	// An account with any is planted in full at the next check, at once,
	// and the field is cleared (install.SyncAccounts). Nothing sets it.
	Staged map[string]time.Time `json:"staged,omitempty"`
}

// AccountID is an opaque handle for Settings. Never accept a path, account
// name or unverified SID from the page.
func AccountID(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return hex.EncodeToString(sum[:8])
}

func ValidAccountID(id string) bool {
	if len(id) != 16 || id != strings.ToLower(id) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

const accountSuffix = "-acct-"

// The original person's keys stay unchanged. Additional copies get separate
// keys in the same flat audit index. BaitState.ID stays the catalog ID.
func AccountBaitID(sid, id string) string { return id + accountSuffix + AccountID(sid) }

func BaitAccountKey(id string) string {
	if base, key, ok := strings.Cut(id, accountSuffix); ok && base != "" && ValidAccountID(key) {
		return key
	}
	return ""
}

func CatalogBaitID(id string) string {
	base, key, found := strings.Cut(id, accountSuffix)
	if found && base != "" && ValidAccountID(key) {
		return base
	}
	return id
}

func (c *Config) Protects(sid string) bool { return !c.AccountsOff[sid] }

// ProtectedUsers is the set that owns the active folders. The original
// account comes first so store IDs stay stable across upgrades.
func (st *State) ProtectedUsers(c *Config) []UserInfo {
	var out []UserInfo
	if c.Protects(c.User.SID) && st.Accounts[c.User.SID].Skipped == "" {
		out = append(out, c.User)
	}
	var ids []string
	for id, u := range st.BaitOwners {
		if a, enrolled := st.Accounts[id]; enrolled && id != "" && id == u.SID && id != c.User.SID && u.Profile != "" && c.Protects(id) && a.Skipped == "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		out = append(out, st.BaitOwners[id])
	}
	return out
}

// AccountChoice is the public, path-free part of the account list.
type AccountChoice struct {
	RemovalFailed bool   `json:"removalFailed,omitempty"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	On            bool   `json:"on"`
	Count         int    `json:"count"`
	Pending       bool   `json:"pending,omitempty"`
	Skipped       string `json:"skipped,omitempty"`
}

func (st *State) AccountChoices(c *Config) []AccountChoice {
	if len(st.Accounts) == 0 {
		return nil
	}
	counts := make(map[string]int)
	for _, b := range st.Baits {
		if b == nil || b.Status == "retired" {
			continue
		}
		owner := b.Owner
		if owner == "" {
			owner = c.User.SID
		}
		counts[owner]++
	}
	var out []AccountChoice
	for id, a := range st.Accounts {
		if id == "" || a.Name == "" {
			continue
		}
		enabled := c.Protects(id) && a.Skipped == ""
		// Off in state is the last choice processed by the service. Pending
		// alongside Off records an incomplete removal, even after restart.
		out = append(out, AccountChoice{
			ID: AccountID(id), Name: a.Name, On: enabled, Count: counts[id], Skipped: a.Skipped,
			Pending:       a.Skipped == "" && (a.Pending || a.Off == enabled || !enabled && counts[id] > 0),
			RemovalFailed: a.Skipped == "" && !enabled && a.Off && a.Pending,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// IgnoreFor returns administrator and legacy rules plus the rules made
// from catches in this account. No owner means only machine-wide rules.
func (c *Config) IgnoreFor(account string) []IgnoreRule {
	var rules []IgnoreRule
	for _, r := range c.Ignore {
		if r.AccountID == "" || (r.AccountID == account && ValidAccountID(account)) {
			rules = append(rules, r)
		}
	}
	return rules
}

// ActiveBait separates live watches from the ownership records that
// cleanup still needs after an opt-out or an unavailable profile.
func (st *State) ActiveBait(c *Config, b *BaitState) bool {
	if b == nil || b.Status == "retired" {
		return false
	}
	sid := b.Owner
	if sid == "" {
		sid = c.User.SID
	}
	return c.Protects(sid) && st.Accounts[sid].Skipped == ""
}

// WatchState is a read-only snapshot for the detector. It deliberately
// shares the state records. Never use this filtered view to save changes.
func (st *State) WatchState(c *Config) *State {
	view := *st
	view.Baits = make(map[string]*BaitState, len(st.Baits))
	for id, b := range st.Baits {
		if st.ActiveBait(c, b) {
			view.Baits[id] = b
		}
	}
	return &view
}

// RecorderOwner resolves a previously recorded Windows audit rule for
// removal only. Legacy rules were armed through the primary account.
// Never substitute another account when the recorded SID disappears.
func (st *State) RecorderOwner(dir string, primary UserInfo) UserInfo {
	sid, bound := st.RecorderOwners[strings.ToLower(dir)]
	if !bound || sid == primary.SID {
		return primary
	}
	if u, ok := st.BaitOwners[sid]; ok && sid != "" && u.SID == sid {
		return u
	}
	// The Windows guard can still use the machine's profile for this SID.
	// Without the original owner record, redirected roots stay unavailable.
	return UserInfo{SID: sid}
}

func (st *State) HasRecorderRules(sid string) bool {
	for _, owner := range st.RecorderOwners {
		if owner == sid && sid != "" {
			return true
		}
	}
	return false
}

// SetRecorderRules updates the undo inventory and releases disabled
// accounts' folder records once their remaining rules have been removed.
func (st *State) SetRecorderRules(primary string, dirs []string, owners map[string]string) {
	before := st.RecorderOwners
	st.RecorderDirs, st.RecorderOwners = dirs, owners
	for _, sid := range before {
		if sid != primary && st.Accounts[sid].Off && !st.HasRecorderRules(sid) {
			st.pruneOwners(primary)
			break
		}
	}
}
