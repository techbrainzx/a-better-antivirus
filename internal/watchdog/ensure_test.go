package watchdog

import (
	"errors"
	"testing"
)

func TestEnsureVerifiesRepair(t *testing.T) {
	denied := errors.New("installer failed")
	for _, tt := range []struct {
		name                   string
		present                bool
		installErr             error
		repaired               bool
		wantChecks, wantWrites int
		wantChanged, wantErr   bool
	}{
		{"already present", true, nil, false, 1, 0, false, false},
		{"installer failed", false, denied, false, 1, 1, false, true},
		{"installer succeeded but check still missing", false, nil, false, 2, 1, false, true},
		{"verified repair", false, nil, true, 2, 1, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checks, writes := 0, 0
			changed, err := ensure(func() bool {
				checks++
				return tt.present || (writes > 0 && tt.repaired)
			}, func() (string, error) {
				writes++
				return "", tt.installErr
			})
			if checks != tt.wantChecks || writes != tt.wantWrites || changed != tt.wantChanged || (err != nil) != tt.wantErr {
				t.Fatalf("checks %d writes %d changed %v err %v", checks, writes, changed, err)
			}
			if tt.installErr != nil && !errors.Is(err, tt.installErr) {
				t.Fatal("original installer error lost")
			}
		})
	}
}
