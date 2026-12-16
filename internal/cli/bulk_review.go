package cli

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

var errBulkReview = errors.New("review the selected alerts again before approving them")

// Manual, command-line and reviewed approvals share the exact same merge.
// Return the final slice index, since widening a rule changes its ID.
func mergeApproval(rules *[]config.IgnoreRule, r config.IgnoreRule) int {
	for i := range *rules {
		x := &(*rules)[i]
		if d, ok := x.MergeBackupAddress(r); ok {
			x.Dest = d
			return i
		}
		if x.Repins(r) {
			x.Script, x.ScriptSHA256 = r.Script, r.ScriptSHA256
		}
		if !x.SameProgram(r) {
			continue
		}
		x.Tricks = x.Tricks || r.Tricks
		if len(r.Baits) == 0 {
			x.Baits = nil
		}
		for _, b := range r.Baits {
			if !x.CoversBait(b) {
				x.Baits = append(x.Baits, b)
			}
		}
		for _, f := range r.Folders {
			if !slices.Contains(x.Folders, f) {
				x.Folders = append(x.Folders, f)
			}
		}
		return i
	}
	*rules = append(*rules, r)
	return len(*rules) - 1
}

type bulkPlan struct {
	next     []config.IgnoreRule
	rules    []config.IgnoreRule // original rule per eligible alert, for the audit trail
	selected []config.IgnoreRule // distinct final scopes
	trusted  []string
	skipped  []trust.Skipped
	changed  []string // only new or modified rule IDs can be revoked from the receipt
	merged   []string
	digest   string
}

type bulkLoad func(string) (*alerts.Alert, error)

// Use only evidence saved with these exact alerts. Never fingerprint a new
// file at the old path or undo a "Not mine" decision during bulk approval.
func planBulk(c *config.Config, ids []string, load bulkLoad) (*bulkPlan, error) {
	if len(ids) == 0 || len(ids) > maxTrustAtOnce {
		return nil, errBulkReview
	}
	p := &bulkPlan{next: slices.Clone(c.Ignore)}
	for i := range p.next {
		p.next[i].Folders = slices.Clone(p.next[i].Folders)
		p.next[i].Baits = slices.Clone(p.next[i].Baits)
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	indices := []int{}
	var byAlert []int
	for _, id := range ids {
		if seen[id] || !alerts.ValidID(id) {
			return nil, errBulkReview
		}
		seen[id] = true
		a, err := load(id)
		if err != nil || a == nil || a.ID != id {
			return nil, errBulkReview
		}
		if err := enc.Encode(a); err != nil {
			return nil, err
		}
		var r config.IgnoreRule
		var why string
		switch {
		case a.Dispute.Active(), a.Verdict.Blocked, a.Verdict.Untrusted != nil, !alerts.Trustable(a):
			why = "This alert needs an individual decision."
		default:
			r, why = trust.Rule(a)
		}
		if why != "" {
			name := ""
			if a.Process != nil {
				name = a.ExeName()
			}
			p.skipped = append(p.skipped, trust.Skipped{ID: id, Program: name, Why: why})
			continue
		}
		p.rules = append(p.rules, r)
		p.trusted = append(p.trusted, id)
		i := mergeApproval(&p.next, r)
		byAlert = append(byAlert, i)
		if !slices.Contains(indices, i) {
			indices = append(indices, i)
		}
	}
	// A second script pin, or a full backup address list, could otherwise
	// displace an earlier selection before we resume its program.
	for j, i := range byAlert {
		if !coversSelection(p.next[i], p.rules[j]) {
			return nil, errBulkReview
		}
	}
	for _, i := range indices {
		r := p.next[i]
		id := r.ID()
		// Do not offer an ambiguous revoke for duplicate pre-existing IDs.
		for j, other := range p.next {
			if i != j && other.ID() == id {
				return nil, errBulkReview
			}
		}
		p.selected = append(p.selected, r)
		// Reordering already-approved backup addresses changes their recency,
		// but not the scope. Never offer to revoke that pre-existing grant.
		if i >= len(c.Ignore) || c.Ignore[i].ID() != id {
			p.changed = append(p.changed, id)
			if i < len(c.Ignore) {
				p.merged = append(p.merged, id)
			}
		}
		r.Note = "" // automatically dated, including across midnight
		if err := enc.Encode(r); err != nil {
			return nil, err
		}
	}
	if err := enc.Encode(p.trusted); err != nil {
		return nil, err
	}
	p.digest = fmt.Sprintf("%x", h.Sum(nil))
	return p, nil
}

func coversSelection(final, selected config.IgnoreRule) bool {
	if final.Dest != nil && selected.Dest != nil && final.Dest.Same(*selected.Dest) {
		selected.Dest = final.Dest
	}
	if !final.SameProgram(selected) || selected.Tricks && !final.Tricks || len(selected.Baits) == 0 && len(final.Baits) != 0 {
		return false
	}
	for _, b := range selected.Baits {
		if !final.CoversBait(b) {
			return false
		}
	}
	for _, f := range selected.Folders {
		if !slices.Contains(final.Folders, f) {
			return false
		}
	}
	return true
}

func (p *bulkPlan) preview(c *config.Config, st *config.State) map[string]any {
	return map[string]any{
		"digest": p.digest, "rules": p.previewRules(c, st), "eligible": nonNilStrings(p.trusted),
		"changed": nonNilStrings(p.changed), "merged": nonNilStrings(p.merged),
		"skipped": append([]trust.Skipped{}, p.skipped...),
	}
}

// Recompute under both writer locks. Return no receipt until the atomic
// settings write succeeds, then preserve it even on reload/resume failure.
func commitBulk(ids []string, digest string, load bulkLoad, update func(func(*config.Config) error) error) (*bulkPlan, error) {
	var p *bulkPlan
	err := update(func(c *config.Config) error {
		current, err := planBulk(c, ids, load)
		if err != nil || current.digest != digest || len(current.rules) == 0 {
			return errBulkReview
		}
		c.Ignore = current.next
		p = current
		return nil
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *bulkPlan) apply(reload func() error, finish func([]config.IgnoreRule, []string, []trust.Skipped) error) error {
	details := map[string]any{"saved": true, "approved": nonNilStrings(p.changed), "trusted": nonNilStrings(p.trusted), "skipped": append([]trust.Skipped{}, p.skipped...)}
	setDetails(details)
	if err := reload(); err != nil {
		return err
	}
	details["reloaded"] = true
	return finish(p.rules, p.trusted, p.skipped)
}

func reviewedBulk(ids []string, confirm string) error {
	if confirm == "" {
		c, err := config.LoadProtectionConfig()
		if err != nil {
			return err
		}
		p, err := planBulk(c, ids, alerts.LoadExact)
		if err != nil {
			return err
		}
		st, _ := config.LoadState()
		setDetails(p.preview(c, st))
		if !jsonMode {
			for _, r := range p.selected {
				fmt.Printf("[%s] %s\n", r.ID(), config.ReviewRule(r))
			}
			for _, x := range p.skipped {
				fmt.Printf("Skipped %s. %s\n", x.ID, x.Why)
			}
			fmt.Println("To save, repeat with --confirm " + p.digest)
		}
		return nil
	}
	// Refused while someone is connected, before anything is saved (round 6).
	for _, id := range ids {
		if a, err := alerts.LoadExact(id); err == nil {
			if err := respond.RefuseWhileConnected(a); err != nil {
				return err
			}
		}
	}
	unlock, err := config.LockAlerts()
	if err != nil {
		return err
	}
	p, err := commitBulk(ids, confirm, alerts.LoadExact, config.UpdateProtection)
	unlock()
	if err != nil {
		return err
	}
	return p.apply(install.Reload, finishBulk)
}
