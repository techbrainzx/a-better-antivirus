package reputation

import (
	"strings"
	"testing"
	"time"
)

// The public EICAR test file's SHA-256 (not malware: every antivirus knows it).
const eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

func TestVerdictAndLines(t *testing.T) {
	var r Result
	r.SHA256 = eicar
	r.Set(Answer{Source: SourceCIRCL, State: StateUnknown})
	r.Set(Answer{Source: SourceCymru, State: StateFailed, Why: "no answer in time"})
	if r.Verdict != StateUnknown {
		t.Errorf("unknown + failed: %q", r.Verdict)
	}
	// a failed answer never replaces one that worked
	r.Set(Answer{Source: SourceCymru, State: StateMalware, Percent: 80})
	r.Set(Answer{Source: SourceCymru, State: StateFailed})
	if a := r.Answer(SourceCymru); a == nil || a.State != StateMalware {
		t.Fatalf("a failure replaced an answer: %+v", r.Answers)
	}
	if r.Verdict != StateMalware {
		t.Errorf("verdict: %q", r.Verdict)
	}
	// VirusTotal's answer comes first
	r.Set(Answer{Source: SourceVirusTotal, State: StateMalware, Detected: 40, Engines: 70})
	if r.Answers[0].Source != SourceVirusTotal {
		t.Errorf("order: %+v", r.Answers)
	}
	var off Result
	off.Set(Answer{Source: SourceCymru, State: StateFailed})
	off.Set(Answer{Source: SourceCIRCL, State: StateFailed})
	if off.Verdict != StateFailed || !strings.Contains(off.Line(), "offline") {
		t.Errorf("offline: %q %q", off.Verdict, off.Line())
	}
	// Merge keeps the older answers it gets no new one for, and the upload time
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	list := Merge([]Result{{SHA256: eicar, Uploaded: at, Answers: []Answer{{Source: SourceVirusTotal, State: StateUnknown}}}},
		Result{SHA256: eicar, Answers: []Answer{{Source: SourceCymru, State: StateMalware, Percent: 90}}})
	got := Find(list, eicar)
	if got == nil || len(got.Answers) != 2 || !got.Uploaded.Equal(at) {
		t.Errorf("merge: %+v", list)
	}
}

func TestCleanAndLink(t *testing.T) {
	if got := Clean("evil‮exe.\x07txt\n"); got != "evilexe.txt" {
		t.Errorf("Clean: %q", got)
	}
	if got := Clean(strings.Repeat("x", 200)); len([]rune(got)) != 81 || !strings.HasSuffix(got, "…") {
		t.Errorf("Clean keeps %d characters", len(got))
	}
	if got := VirusTotalLink(strings.ToUpper(eicar)); got != "https://www.virustotal.com/gui/file/"+eicar {
		t.Errorf("link: %q", got)
	}
	for _, bad := range []string{"", "abc", eicar + "0", strings.Repeat("g", 64), "../" + eicar[3:], eicar[:63] + "/"} {
		if VirusTotalLink(bad) != "" {
			t.Errorf("a link for %q", bad)
		}
	}
	if !IsVirusTotalLink(VirusTotalLink(eicar)) || IsVirusTotalLink("https://www.virustotal.com/gui/file/"+eicar+"?x=1") || IsVirusTotalLink("https://evil.example/gui/file/"+eicar) {
		t.Error("IsVirusTotalLink")
	}
}
