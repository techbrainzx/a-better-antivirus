package alerts

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/reputation"
)

func sha(n int) string { return fmt.Sprintf("%064x", n) }

// What's looked up of a catch: the program, what it ran, what started it
// (still running) and its unsigned add-ons; each once; never a bait (a
// host program's payload that is one), never a file without a fingerprint.
func TestCatchFiles(t *testing.T) {
	a := &Alert{ID: "x", Tier: config.TierCritical, Process: &Process{
		Image: `C:\Windows\System32\rundll32.exe`, SHA256: strings.ToUpper(sha(1)), Signature: provenance.Result{Valid: true, Signer: "Microsoft Windows"},
		Hosted:  &Hosted{Kind: "dll", Path: `C:\Users\b\AppData\Local\Temp\evil.dll`, SHA256: sha(2)},
		Parents: []procinfo.Parent{{Image: `C:\Users\b\Downloads\setup.exe`, SHA256: sha(3)}, {Image: `C:\gone.exe`, SHA256: sha(4), Exited: true}, {Image: `C:\Windows\explorer.exe`, SHA256: sha(1)}},
		Modules: []Module{{Path: `C:\x\signed.dll`, SHA256: sha(5), Signature: provenance.Result{Valid: true}}, {Path: `C:\x\unsigned.dll`, SHA256: sha(6)},
			{Path: `C:\x\linked.dll`, SHA256: sha(7), Skip: "it's reached through a link"}, {Path: `C:\x\nohash.dll`}},
	}}
	var got []string
	for _, f := range CatchFiles(a) {
		got = append(got, f.Role+" "+f.SHA256[60:])
	}
	if want := []string{"program 0001", "payload 0002", "parent 0003", "module 0006"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if f, ok := MainFile(a); !ok || f.Role != RolePayload {
		t.Errorf("main file: %+v", f)
	}
	// a payload that's a bait is never one of them
	a.Process.Hosted.Bait = "passwords"
	for _, f := range CatchFiles(a) {
		if f.Role == RolePayload {
			t.Error("a bait was a catch file")
		}
	}
	if f, ok := MainFile(a); !ok || f.Role != RoleProgram {
		t.Errorf("main file: %+v", f)
	}
	if _, ok := a.CatchFile(sha(4)); ok {
		t.Error("an exited parent")
	}
	// at most MaxCatchFiles
	for i := 0; i < 30; i++ {
		a.Process.Modules = append(a.Process.Modules, Module{Path: fmt.Sprintf(`C:\m\%d.dll`, i), SHA256: sha(100 + i)})
	}
	if n := len(CatchFiles(a)); n != MaxCatchFiles {
		t.Errorf("%d files", n)
	}
}

func TestCaught(t *testing.T) {
	p := &Process{Image: "/tmp/x", SHA256: sha(1)}
	for _, c := range []struct {
		a    Alert
		want bool
	}{
		{Alert{Tier: config.TierCritical, Process: p}, true},
		{Alert{Tier: config.TierWarn, Process: p}, true},
		{Alert{Tier: config.TierInfo, Process: p}, false},
		{Alert{Tier: config.TierCritical, Process: p, Test: true}, false},
		{Alert{Tier: config.TierCritical, Process: p, Status: StatusNoted}, false},
		{Alert{Tier: config.TierCritical}, false},
	} {
		if got := c.a.Caught(); got != c.want {
			t.Errorf("%+v: %v", c.a, got)
		}
	}
}

func TestMergeKeepsSavedReputation(t *testing.T) {
	up := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	disk := &Alert{ID: "x", Reputation: []reputation.Result{{SHA256: sha(1), Uploaded: up, Answers: []reputation.Answer{{Source: reputation.SourceVirusTotal, State: reputation.StateUnknown}}}}}
	svc := &Alert{ID: "x", Reputation: []reputation.Result{{SHA256: sha(2), Answers: []reputation.Answer{{Source: reputation.SourceCymru, State: reputation.StateMalware, Percent: 90}}}}}
	out := Merge(disk, svc)
	if r := reputation.Find(out.Reputation, sha(1)); r == nil || !r.Uploaded.Equal(up) {
		t.Errorf("lost the disk's: %+v", out.Reputation)
	}
	if r := reputation.Find(out.Reputation, sha(2)); r == nil || r.Verdict != reputation.StateMalware {
		t.Errorf("lost the service's: %+v", out.Reputation)
	}
	if out := Merge(disk, &Alert{ID: "x"}); len(out.Reputation) != 1 {
		t.Errorf("a save without lookups dropped them: %+v", out.Reputation)
	}
}

func TestFileDetails(t *testing.T) {
	a := &Alert{ID: "x", Tier: config.TierCritical, Process: &Process{Image: "/tmp/evil", SHA256: sha(1)}}
	lines := strings.Join(FileDetails(a), "\n")
	if !strings.Contains(lines, "SHA-256 "+sha(1)) || !strings.Contains(lines, "Not looked up yet.") || !strings.Contains(lines, reputation.VirusTotalLink(sha(1))) {
		t.Errorf("before: %s", lines)
	}
	a.Reputation = []reputation.Result{{SHA256: sha(1), Answers: []reputation.Answer{{Source: reputation.SourceCymru, State: reputation.StateMalware, Percent: 87}}}}
	a.Reputation[0].Verdict = reputation.Combine(a.Reputation[0].Answers)
	if lines := strings.Join(FileDetails(a), "\n"); !strings.Contains(lines, "Known malware: detected by 87% of antiviruses (Team Cymru).") {
		t.Errorf("after: %s", lines)
	}
}
