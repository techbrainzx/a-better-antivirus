package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestBulkReviewScope(t *testing.T) {
	r := config.IgnoreRule{Path: "/example", Baits: []string{"discord"}, CommandLine: "private-command", StarterCommand: "private-starter", Note: "private-note"}
	p := bulkPlan{selected: []config.IgnoreRule{r}}
	b, err := json.Marshal(p.preview(&config.Config{}, nil))
	if err != nil || strings.Contains(string(b), "private-") || !strings.Contains(string(b), r.ID()) || !strings.Contains(string(b), "discord") {
		t.Fatal("preview lost the rule scope or exposed private text", err)
	}
}
