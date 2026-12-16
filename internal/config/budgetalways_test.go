package config

import (
	"slices"
	"testing"
	"time"
)

// One record per program of a lineage: a second "Always allow" adds its
// stores to the first's.
func TestNoteBudgetAlways(t *testing.T) {
	var st State
	st.NoteBudgetAlways(BudgetAlways{Lineage: "terminal:501", Image: "/usr/bin/rsync", Units: []string{"store:chrome"}, At: time.Now()})
	st.NoteBudgetAlways(BudgetAlways{Lineage: "terminal:501", Image: "/USR/bin/rsync", Units: []string{"store:brave"}, At: time.Now()})
	st.NoteBudgetAlways(BudgetAlways{Lineage: "terminal:501", Image: "/usr/bin/tar", Units: []string{"store:chrome"}, At: time.Now()})
	if len(st.BudgetAlways) != 2 || !slices.Contains(st.BudgetAlways[0].Units, "store:chrome") || !slices.Contains(st.BudgetAlways[0].Units, "store:brave") {
		t.Fatalf("%+v", st.BudgetAlways)
	}
}
