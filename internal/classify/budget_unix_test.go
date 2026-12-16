//go:build darwin || linux

package classify

import "testing"

// noBudgetPass: a command typed at a terminal, or a coding agent's, may go
// through many apps' data without being taken for a sweep (SweepExempt),
// but that buys no more than anyone's one look (the engine's budget,
// 2026-12-14 round 2): never BudgetExempt for who started it.
func noBudgetPass(t *testing.T, pid uint32, image string, v Verdict) {
	t.Helper()
	if (v.Typed || v.Agent != "") && (&Classifier{}).BudgetExempt(image, pid, nil) {
		t.Errorf("typed %v, agent %q: exempt from the budget (%q)", v.Typed, v.Agent, v.Reasons)
	}
}
