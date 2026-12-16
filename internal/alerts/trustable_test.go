package alerts

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// "It's mine" is for a program of its own, never a host program, a browser
// left running, a miner or a test (the app keeps it after a kill by this).
func TestTrustable(t *testing.T) {
	prog := &Process{Image: `C:\Users\sam\Downloads\x.exe`}
	cases := []struct {
		name string
		a    *Alert
		want bool
	}{
		{"read", &Alert{Kind: KindRead, Process: prog}, true},
		{"clipper", &Alert{Kind: KindClipper, Process: prog}, true},
		{"no program", &Alert{Kind: KindRead}, false},
		{"test", &Alert{Kind: KindRead, Process: prog, Test: true}, false},
		{"miner", &Alert{Kind: KindPoolClient, Process: prog}, false},
		{"host", &Alert{Kind: KindRead, Process: prog, Verdict: classify.Verdict{Host: true}}, false},
		{"browser kept", &Alert{Kind: KindRead, Process: prog, Verdict: classify.Verdict{KeepRunning: true}}, false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := Trustable(c.a); got != c.want {
			t.Errorf("%s: Trustable = %v, want %v", c.name, got, c.want)
		}
	}
}
