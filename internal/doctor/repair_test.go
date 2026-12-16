package doctor

import "testing"

func TestRepairOnlyRechecksItsTarget(t *testing.T) {
	var writes, reads int
	plan := repairPlan{
		check: func(add addResult) {
			reads++
			if writes == 0 {
				add(Warning, "Recent files", "1 shortcut", "aba doctor --fix")
			} else {
				add(OK, "Recent files", "none", "")
			}
		},
		fix: func() { writes++ },
	}
	for _, id := range []string{"warning", "recent", "recent"} {
		rows, err := plan.run(id)
		if err != nil || len(rows) != 1 || (id == "recent" && rows[0].Level != OK) {
			t.Fatalf("%s: %v %v", id, rows, err)
		}
	}
	if writes != 1 || reads != 4 {
		t.Fatalf("writes %d reads %d", writes, reads)
	}
	plan.check = func(add addResult) {}
	if _, err := plan.run("recent"); err == nil {
		t.Fatal("missing evidence treated as a repair")
	}
}

func TestRepairScope(t *testing.T) {
	for _, tc := range []struct{ name, detail, id string }{
		{"Recent files", "1 shortcut", "recent"},
		{"Stopped warning", "", "warning"},
		{"Service", "stopped: unavailable", "service"},
		{"Service", "running but no heartbeat", ""},
		{"Baits", "missing", ""},
	} {
		r := Result{Level: Problem, Name: tc.name, Detail: tc.detail, Fix: "aba doctor --fix"}
		if got := r.RepairID(); got != tc.id {
			t.Errorf("%s got %q", tc.name, got)
		}
		r.Level = Note
		if r.RepairID() != "" {
			t.Fatal("offered repair for a note")
		}
	}
}
