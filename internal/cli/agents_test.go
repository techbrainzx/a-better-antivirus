package cli

import (
	"errors"
	"reflect"
	"testing"
)

// E08: after the change is saved, the output says whether the service was
// asked to apply it; a failed request is reported as saved-not-applied,
// never as done and never as a failed change.
func TestAgentsReportsReloadSeparately(t *testing.T) {
	old := jsonDetails
	t.Cleanup(func() { jsonDetails = old })
	if err := reportAgentsReload("off", nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(jsonDetails, map[string]any{"saved": true, "reload": "requested"}) {
		t.Fatalf("requested: %v", jsonDetails)
	}
	if err := reportAgentsReload("off", errors.New("the service isn't running")); err != nil {
		t.Fatal("a saved change isn't a failed one", err)
	}
	if !reflect.DeepEqual(jsonDetails, map[string]any{"saved": true, "reload": "failed"}) {
		t.Fatalf("failed: %v", jsonDetails)
	}
}
