package service

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Windows recorder rules. The account comes from the same qualified ID
// accountStores assigned during discovery. A path alone never selects it.
// The held-directory guard still checks the actual Windows profile, every
// component and the owner of any redirected folder.
type recorderAuditOps struct {
	hold       func(config.UserInfo, string, func(string) error) error
	has        func(string) (bool, error)
	set, clear func(string) error
	update     func(func(*config.State) error) error
	logf       func(string, ...any)
}

type recorderDir struct {
	path     string
	user     config.UserInfo
	ids      []string
	conflict bool
}

func recorderUsers(cfg *config.Config, st *config.State) map[string]config.UserInfo {
	users := map[string]config.UserInfo{}
	for _, u := range st.ProtectedUsers(cfg) {
		if u.SID == "" || u.Profile == "" {
			continue
		}
		key := ""
		if u.SID != cfg.User.SID {
			key = config.AccountID(u.SID)
		}
		if _, exists := users[key]; exists {
			u = config.UserInfo{} // ambiguous account key
		}
		users[key] = u
	}
	return users
}

func recorderDirUser(users map[string]config.UserInfo, store baits.Store, dir string) config.UserInfo {
	key := config.BaitAccountKey(store.ID)
	u := users[key]
	if u.SID == "" || store.ID == "" || (key == "" && strings.Contains(store.ID, "-acct-")) ||
		store.Root == "" || !(paths.Same(dir, store.Root) || paths.Under(dir, store.Root)) {
		return config.UserInfo{}
	}
	for _, other := range users {
		if other.SID != u.SID && other.Profile != "" && (paths.Same(dir, other.Profile) || paths.Under(dir, other.Profile)) {
			return config.UserInfo{}
		}
	}
	return u
}

// Record a new owner before changing the SACL. A failed write must not
// leave the machine with a rule the uninstaller knows nothing about.
func (ops recorderAuditOps) remember(cfg *config.Config, d *recorderDir) error {
	return ops.update(func(st *config.State) error {
		key := strings.ToLower(d.path)
		user := recorderUsers(cfg, st)[config.BaitAccountKey(d.ids[0])]
		if user.SID != d.user.SID || !paths.Same(user.Profile, d.user.Profile) {
			return errors.New("the protected account changed during the check")
		}
		if sid, ok := st.RecorderOwners[key]; ok && sid != user.SID {
			return errors.New("the recorded audit rule belongs to another account")
		}
		if st.RecorderOwners == nil {
			st.RecorderOwners = map[string]string{}
		}
		st.RecorderOwners[key] = user.SID
		if !slices.ContainsFunc(st.RecorderDirs, func(path string) bool { return strings.EqualFold(path, d.path) }) {
			st.RecorderDirs = append(st.RecorderDirs, d.path)
		}
		return nil
	})
}

func (ops recorderAuditOps) reconcile(cfg *config.Config, state *config.State, stores []baits.Store, prev map[string]string, busy map[string]time.Time, now time.Time) (armed map[string]string, owners map[string]config.UserInfo, why, gap map[string]string) {
	armed, owners = map[string]string{}, map[string]config.UserInfo{}
	why, gap = map[string]string{}, map[string]string{}
	users := recorderUsers(cfg, state)
	want := map[string]*recorderDir{}
	for _, store := range stores {
		for _, dir := range store.Dirs() {
			k := strings.ToLower(dir)
			if t, ok := busy[k]; ok && now.Sub(t) < 24*time.Hour {
				why[store.ID] = "Windows was logging too many opens of " + dir + ", so ABA isn't watching it until " + t.Add(24*time.Hour).Format("Jan 2 15:04")
				continue
			}
			u := recorderDirUser(users, store, dir)
			d := want[k]
			if d == nil {
				d = &recorderDir{path: dir, user: u}
				want[k] = d
			}
			if sid, ok := state.RecorderOwners[k]; u.SID == "" || d.user.SID != u.SID || ok && sid != u.SID {
				d.conflict = true
			}
			d.ids = append(d.ids, store.ID)
		}
	}

	removed := map[string]bool{}
	for _, dir := range state.RecorderDirs {
		k := strings.ToLower(dir)
		if want[k] != nil {
			continue
		}
		u := state.RecorderOwner(dir, cfg.User)
		if err := ops.hold(u, dir, ops.clear); err != nil && !baits.RecorderDirGone(u, dir, err) {
			ops.logf("flight recorder: taking the audit rule off %s: %v", dir, err)
			continue // leave its owner and undo record in place for retry
		}
		removed[k] = true
	}
	if len(removed) > 0 {
		if err := ops.update(func(st *config.State) error {
			dirs := slices.DeleteFunc(st.RecorderDirs, func(dir string) bool {
				k := strings.ToLower(dir)
				return removed[k] && st.RecorderOwners[k] == state.RecorderOwners[k]
			})
			kept := map[string]string{}
			for _, dir := range dirs {
				k := strings.ToLower(dir)
				if sid, ok := st.RecorderOwners[k]; ok {
					kept[k] = sid
				}
			}
			st.SetRecorderRules(cfg.User.SID, dirs, kept)
			return nil
		}); err != nil {
			ops.logf("flight recorder: saving audit rule removals: %v", err)
		}
	}
	for k, d := range want {
		if d.conflict {
			for _, id := range d.ids {
				why[id] = "ABA couldn't confirm which protected account owns this folder"
			}
			continue
		}
		changed := false
		err := ops.hold(d.user, d.path, func(dir string) error {
			has, err := ops.has(dir)
			if err != nil {
				return err
			}
			if state.RecorderOwners[k] != d.user.SID {
				if err := ops.remember(cfg, d); err != nil {
					return err
				}
			}
			if has {
				return nil
			}
			changed = true
			if err := ops.set(dir); err != nil {
				return err
			}
			if ok, err := ops.has(dir); err != nil {
				return err
			} else if !ok {
				return errors.New("Windows didn't confirm the audit rule")
			}
			return nil
		})
		if err != nil {
			for _, id := range d.ids {
				if why[id] == "" {
					why[id] = "ABA couldn't put its audit rule on " + d.path + " (" + err.Error() + ")"
				}
			}
			continue
		}
		armed[k], owners[k] = d.path, d.user
		if changed {
			for _, id := range d.ids {
				if _, was := prev[k]; was {
					gap[id] = "the audit rule on " + d.path + " was gone (taken off, or the folder made anew), and was put back"
				} else if len(prev) > 0 && gap[id] == "" {
					gap[id] = "a new folder of it appeared (" + d.path + "), which ABA only watches from its next check"
				}
			}
		}
	}
	return
}
