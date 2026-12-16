package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// mac-pass-4: updating with the installer (not `aba update`) left an open
// app on the old version: nothing said an update had finished.
func TestNoteInstallerUpdate(t *testing.T) {
	now := time.Now()
	st := &config.State{}
	noteInstallerUpdate(st, "", "v2", now)
	noteInstallerUpdate(st, "v2", "v2", now)
	if st.Update != nil {
		t.Fatalf("first start or same version recorded an update: %+v", st.Update)
	}
	noteInstallerUpdate(st, "v1", "v2", now)
	if st.Update == nil || st.Update.UpdatedTo != "v2" || !st.Update.UpdatedAt.Equal(now) {
		t.Fatalf("installer update not recorded: %+v", st.Update)
	}
	// One `aba update` recorded keeps its own words.
	st.Update = &config.UpdateStatus{UpdatedTo: "v3", UpdatedAt: now.Add(-time.Minute), LastResult: "updated from v2 to v3"}
	noteInstallerUpdate(st, "v2", "v3", now)
	if st.Update.LastResult != "updated from v2 to v3" || !st.Update.UpdatedAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("aba update's record overwritten: %+v", st.Update)
	}
}
