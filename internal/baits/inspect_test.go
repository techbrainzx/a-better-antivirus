package baits

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestGuardedHealthCheck(t *testing.T) {
	old, own := guardedFile, OwnOpen
	defer func() { guardedFile, OwnOpen = old, own }()
	announced := 0
	OwnOpen = func(string) func() { announced++; return func() { announced-- } }
	f := config.BaitFile{Path: filepath.Join(t.TempDir(), "missing"), Audit: true, Size: 123, ModTime: time.Now()}
	bs := &config.BaitState{Files: []config.BaitFile{f}}
	for _, tc := range []struct {
		size             int64
		stamp            time.Time
		audit, inspected bool
		want             string
	}{
		{123, f.ModTime, true, true, ""},
		{123, f.ModTime, false, true, "no-audit"},
		{124, f.ModTime, true, true, "modified"},
		{123, f.ModTime.Add(time.Second), true, true, "modified"},
		{123, f.ModTime, true, false, "missing"},
	} {
		guardedFile = func(got config.BaitFile) (int64, time.Time, bool, bool) {
			if announced != 0 || got.Path != f.Path {
				t.Fatal("unexpected open")
			}
			return tc.size, tc.stamp, tc.audit, tc.inspected
		}
		got := Check(bs)
		if announced != 0 || (tc.want == "" && len(got) != 0) || (tc.want != "" && (len(got) != 1 || got[0].Kind != tc.want)) {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
}
