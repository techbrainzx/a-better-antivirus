package respond

import (
	"errors"
	"fmt"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
)

// PreviewReconnect uses the same read-only preview as Home. The desktop
// can show the review without linking the response or firewall packages.
func PreviewReconnect(st *config.State) *config.ReconnectPlan {
	return st.PreviewReconnect()
}

// ReconnectResult distinguishes network work from saving its outcome.
// Even successful network work cannot establish internet connectivity.
type ReconnectResult struct {
	Changed  bool   `json:"changed"`
	Enabled  int    `json:"enabled"`
	Failed   int    `json:"failed"`
	Firewall string `json:"firewall"` // pending, failed, removed
	Saved    bool   `json:"saved"`
}

var errIsolationChanged = errors.New("network isolation changed or is incomplete. Review it again")

// Reconnect never answers an alert, drops a service hold or unblocks a
// program. Unlike explicit emergency Release it must fail closed if the
// reviewed state cannot be checked under the lock before doing any work.
func Reconnect(id, digest string) (ReconnectResult, error) {
	return reconnect(id, digest, config.UpdateState, netguard.EnableAdapters, func() error {
		if err := netguard.Unisolate(); err != nil {
			return err
		}
		status, err := netguard.GetStatus()
		if err != nil {
			return err
		}
		if status.Isolated {
			return errors.New("ABA's isolation rules are still in place")
		}
		return nil
	})
}

func reconnect(id, digest string, update func(func(*config.State) error) error, enable func([]string) error, remove func() error) (ReconnectResult, error) {
	r := ReconnectResult{Firewall: "pending"}
	var failures error
	err := update(func(st *config.State) error {
		p := PreviewReconnect(st)
		if p == nil || st.Isolation.AlertID != id || p.Digest != digest {
			r.Changed = true
			return errIsolationChanged
		}
		// Keep the firewall in place until every adapter succeeds. Save
		// just the failed adapters so retry won't enable the others again.
		var pending []string
		for _, name := range st.DisabledAdapters {
			if err := enable([]string{name}); err != nil {
				pending = append(pending, name)
				failures = errors.Join(failures, fmt.Errorf("enable adapter: %w", err))
				r.Failed++
			} else {
				r.Enabled++
			}
		}
		st.DisabledAdapters = pending
		if len(pending) != 0 {
			return nil
		}
		// Method records the first form of isolation. A subsequent catch
		// may also have added firewall rules to an adapter-only record.
		if err := remove(); err != nil {
			r.Firewall = "failed"
			failures = fmt.Errorf("remove and verify isolation rules: %w", err)
			return nil
		}
		r.Firewall = "removed"
		st.Isolation = nil
		return nil
	})
	r.Saved = err == nil
	return r, errors.Join(failures, err)
}
