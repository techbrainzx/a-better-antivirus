package cli

import (
	"encoding/json"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Use the redacted terminal review for structured
// output too, preserving the ID of the unredacted rule.
func (p *bulkPlan) previewRules(_ *config.Config, _ *config.State) []map[string]any {
	rows := make([]map[string]any, 0, len(p.selected))
	for _, r := range p.selected {
		rows = append(rows, map[string]any{"id": r.ID(), "scope": json.RawMessage(config.ReviewRule(r))})
	}
	return rows
}
