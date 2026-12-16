package config

import (
	"encoding/json"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ToolboxPrint is a toolbox container's tool as it was the first time it
// was seen typed at the container's terminal: its file's fingerprint, and
// when. A later read by a different file under that name isn't let off as
// typed (see classify's toolbox_linux.go). Kept by container and path in
// it: "fedora-toolbox-45 toolbox\x00/usr/bin/cat".
type ToolboxPrint struct {
	SHA256 string    `json:"sha256"`
	First  time.Time `json:"first"`
}

// maxToolboxPrints: (a few dozen tools in a few containers; never a file
// that grows without end).
const maxToolboxPrints = 2000

// LoadToolboxPrints is what SaveToolboxPrints kept (empty when none).
func LoadToolboxPrints() map[string]ToolboxPrint {
	m := map[string]ToolboxPrint{}
	if b, err := os.ReadFile(paths.ToolboxPrintsFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// SaveToolboxPrints keeps m (at most maxToolboxPrints of them).
func SaveToolboxPrints(m map[string]ToolboxPrint) error {
	if len(m) > maxToolboxPrints {
		return nil
	}
	return writeJSONAtomic(paths.ToolboxPrintsFile(), m)
}
