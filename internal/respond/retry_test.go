package respond

import (
	"errors"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestResponseRetryAfterPartialFailure(t *testing.T) {
	alive, resume, unblock := aliveProcess, resumeProcess, unblockProgram
	t.Cleanup(func() { aliveProcess, resumeProcess, unblockProgram = alive, resume, unblock })
	failure := errors.New("busy")
	aliveProcess = func(pid uint32, ct int64) bool { return true }
	resumeProcess = func(pid uint32) error {
		if pid == 20 {
			return failure
		}
		return nil
	}
	unblockProgram = func(path string) error { return failure }
	frozen := []config.FrozenProcess{{PID: 10, CreateTime: 1, AlertID: "a"}, {PID: 20, CreateTime: 2, AlertID: "a"}, {PID: 30, AlertID: "b"}}
	blocked := []config.BlockedProgram{{Path: "notes", AlertID: "a"}}
	resolved := false
	resolve := func(id, note string) error { resolved = true; return nil }
	rep := &Report{}
	frozen = resumeWhere(frozen, "a", rep)
	blocked = unblockWhere(blocked, "a", rep)
	if err := rep.finish("a", "released", resolve); err == nil || resolved || len(frozen) != 2 || frozen[0].PID != 20 || len(blocked) != 1 {
		t.Fatalf("partial release: %+v %+v %+v, error %v", rep, frozen, blocked, err)
	}
	resumeProcess = func(pid uint32) error { return nil }
	unblockProgram = func(path string) error { return nil }
	rep = &Report{}
	frozen = resumeWhere(frozen, "a", rep)
	blocked = unblockWhere(blocked, "a", rep)
	if err := rep.finish("a", "released", func(string, string) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("save failure lost: %v", err)
	}
	if err := rep.finish("a", "released", resolve); err != nil || !resolved || len(frozen) != 1 || frozen[0].AlertID != "b" || len(blocked) != 0 {
		t.Fatalf("retry: %+v %+v %+v, error %v", rep, frozen, blocked, err)
	}
	aliveProcess = func(uint32, int64) bool { t.Fatal("checked incomplete identity"); return true }
	rep = &Report{}
	if keep := resumeWhere(frozen, "b", rep); len(keep) != 1 || len(rep.Errors) != 1 {
		t.Fatalf("incomplete identity: %+v %+v", rep, keep)
	}
}

func TestNetworkReleaseKeepsNewIsolation(t *testing.T) {
	snap := &config.State{Isolation: &config.Isolation{AlertID: "a"}, DisabledAdapters: []string{"example"}}
	st := &config.State{Isolation: &config.Isolation{AlertID: "b"}, DisabledAdapters: []string{"example"}}
	rep := &Report{}
	recordNetworkRelease(st, snap, rep)
	if st.Isolation == nil || st.Isolation.AlertID != "b" || len(st.DisabledAdapters) != 1 || len(rep.Errors) == 0 {
		t.Fatal("new isolation wasn't preserved")
	}
	st.Isolation.AlertID = "a"
	rep = &Report{}
	recordNetworkRelease(st, snap, rep)
	if st.Isolation != nil || len(st.DisabledAdapters) != 0 || len(rep.Errors) != 0 {
		t.Fatal("verified release didn't clear the record")
	}
}
