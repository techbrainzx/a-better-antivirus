package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// The final Windows run, line 4: a project tool a build script called
// (deploytool.exe) read your SSH key (its one look, let go), then your
// Docker and Kubernetes logins, which were logged "already frozen (caught
// a moment ago): not judged again" while it ran on unfrozen to the end.
// "Already frozen" is only said of a process that is.
func TestNotFrozenIsNeverAlreadyFrozen(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	tool := filepath.Join(filepath.Dir(realUser().Documents), "proj", "bin", "deploytool")
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	run := func(pid uint32, now time.Time) {
		ops.images[pid] = tool
		read := func(st detect.RealStore, at time.Time) {
			r := st
			e.HandleRealRead(&detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: tool, Created: ops.CreateTime(pid), Path: filepath.Join(filepath.Dir(realUser().Documents), "x"), Real: &r})
		}
		read(detect.RealStore{ID: "ssh", Name: "your SSH keys", Kind: baits.StoreKeys, Dev: "ssh"}, now)
		read(detect.RealStore{ID: "docker-config", Name: "your Docker login", Kind: baits.StoreKeys, Dev: "docker"}, now.Add(2*time.Second))
		read(detect.RealStore{ID: "kube-config", Name: "your Kubernetes login", Kind: baits.StoreKeys, Dev: "kube"}, now.Add(4*time.Second))
	}
	// The first run (pid 1416 in the run): its look, then caught; it ends,
	// and its catch stays unanswered. Then the same tool again (pid 4648).
	run(1416, time.Now())
	delete(ops.images, 1416)
	const pid = 4648
	ops.logs = nil
	run(pid, time.Now())
	for _, l := range ops.logs {
		if strings.Contains(l, "already frozen") {
			t.Errorf("not frozen, yet logged: %s", l)
		}
	}
	// Judged on its own instead, as the first run was: held at its third
	// kind of keys in a day.
	if !ops.frozen(pid) {
		t.Fatalf("the second run wasn't judged and held:\n%s", strings.Join(ops.logs, "\n"))
	}
}

// Mac look 3 on 4i, line 11: a scan you said was yours ("It's mine", a
// rule that names its signer) is held at each bait until its signature is
// known, then let go. Its read of your login keychain, during one of
// those holds, was "already frozen (caught a moment ago): not judged
// again", and nothing ever judged it. The hold's verdict is waited for:
// let go, the read is judged.
func TestRealReadDuringHoldLetGoIsJudged(t *testing.T) {
	e, ops, _ := realEngine(t, true)
	const pid = 424251
	ops.images[pid] = downloaded()
	// A bait's hold on it right now (the event log's, before the verdict),
	// let go a moment later.
	ct := ops.CreateTime(pid)
	e.mu.Lock()
	e.eventFrozen[pid] = pidMark{at: time.Now(), ct: ct}
	e.mu.Unlock()
	go func() {
		time.Sleep(300 * time.Millisecond)
		e.unmarkEventFrozen(pid, ct)
	}()
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
	for _, l := range ops.logs {
		if strings.Contains(l, "already frozen") {
			t.Errorf("let go, yet logged: %s", l)
		}
	}
	if !ops.frozen(pid) || len(ops.alerts()) != 1 {
		t.Fatalf("the read during the hold wasn't judged:\n%s", strings.Join(ops.logs, "\n"))
	}
}

// A hold that stays (no alert yet, never let go) is still a catch: past
// the wait, the read is said as before and not judged a second time.
func TestRealReadDuringHoldThatStays(t *testing.T) {
	old := heldVerdictWait
	heldVerdictWait = 200 * time.Millisecond
	t.Cleanup(func() { heldVerdictWait = old })
	e, ops, _ := realLevel(t, config.RealDataStandard)
	tool := filepath.Join(filepath.Dir(realUser().Documents), "proj", "bin", "deploytool")
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	const pid = 5121
	ops.images[pid] = tool
	ct := ops.CreateTime(pid)
	e.mu.Lock()
	e.eventFrozen[pid] = pidMark{at: time.Now(), ct: ct}
	e.mu.Unlock()
	r := detect.RealStore{ID: "kube-config", Name: "your Kubernetes login", Kind: baits.StoreKeys, Dev: "kube"}
	e.HandleRealRead(&detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: tool, Created: ct, Path: filepath.Join(filepath.Dir(realUser().Documents), "x"), Real: &r})
	if !strings.Contains(strings.Join(ops.logs, "\n"), "already frozen (caught a moment ago)") {
		t.Fatalf("a hold that stays wasn't said as one:\n%s", strings.Join(ops.logs, "\n"))
	}
}
