package install

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// (Upkeep and the state helpers use the system's data folder and plant real
// baits: not run here. The service's end of it is in the VM checks.)

func TestPruneUpkeepDropsOldAsks(t *testing.T) {
	now := time.Now()
	got := pruneUpkeep([]config.UpkeepAsk{{ID: "old", Asked: now.Add(-upkeepKeep - time.Second)}, {ID: "new", Asked: now.Add(-time.Minute)}}, now)
	if len(got) != 1 || got[0].ID != "new" {
		t.Fatalf("%+v", got)
	}
}

func TestDoUpkeepUnknown(t *testing.T) {
	if _, err := DoUpkeep(&config.Config{}, "format-disk", ""); err == nil {
		t.Fatal("an unknown upkeep was done")
	}
}
