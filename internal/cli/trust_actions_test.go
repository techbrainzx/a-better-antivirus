package cli

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

func TestTrustRespectsPriorActions(t *testing.T) {
	done := alerts.DisputeStep{ID: alerts.StepIsolate, State: alerts.StepDone, IsolationID: "q1"}
	block := alerts.DisputeStep{ID: alerts.StepBlock, State: alerts.StepDone}
	undone := alerts.DisputeStep{ID: alerts.StepBlock, State: alerts.StepUndone}

	if err := checkPriorActions(&alerts.Alert{ID: "20261214-010203-0001"}); err != nil {
		t.Fatalf("no Not mine: %v", err)
	}
	a := &alerts.Alert{ID: "20261214-010203-0001", Dispute: &alerts.Dispute{Steps: []alerts.DisputeStep{done, block}}}
	err := checkPriorActions(a)
	if err == nil || !strings.Contains(err.Error(), "Review the changes") || !strings.Contains(err.Error(), alerts.StepIsolate) {
		t.Fatalf("cleanup in force must stop trust and point to the reviewed undo: %v", err)
	}
	if !a.Dispute.Active() || a.Dispute.Steps[0].State != alerts.StepDone {
		t.Fatal("a refused trust must leave the cleanup in place")
	}
	// Nothing left to undo (each step reviewed and undone already): trust goes ahead.
	a.Dispute.Steps = []alerts.DisputeStep{undone}
	if err := checkPriorActions(a); err != nil {
		t.Fatalf("nothing left: %v", err)
	}
}
