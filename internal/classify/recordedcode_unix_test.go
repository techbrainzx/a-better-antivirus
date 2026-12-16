//go:build linux || darwin

package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// An ended shell or interpreter in the chain, or the reader itself, is
// judged by what ABA's record kept of its command (recordedCode): the
// script it ran, named only by its full path; code fed through its input
// is where the commands came from, unless it was a terminal's own shell.
// With the record's command line left out, each case is what it was before
// (asBefore), or the new case fails.
type endedCase struct {
	name   string
	record []procinfo.Ancestor // what started the reader (32), the reader's parent first
	tier   config.Tier
	reason string // in the first reason ("": the verdict is as without the command)
}

func checkEnded(t *testing.T, procs func() map[uint32]proc, reader string, cases []endedCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := func(record []procinfo.Ancestor) Verdict {
				world(t, procs())
				view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
					if pid == 32 && ct == 32 {
						return record
					}
					return nil
				}
				v, _ := verdict(32, reader)
				return v
			}
			v := run(tc.record)
			if tc.reason == "" {
				bare := append([]procinfo.Ancestor(nil), tc.record...)
				for i := range bare {
					bare[i].CmdLine = ""
				}
				if was := run(bare); v.Tier != was.Tier || v.Reasons[0] != was.Reasons[0] {
					t.Fatalf("%s %q, want as before: %s %q", v.Tier, v.Reasons, was.Tier, was.Reasons)
				}
				return
			}
			if v.Tier != tc.tier || !strings.Contains(v.Reasons[0], tc.reason) {
				t.Fatalf("%s %q, want %s with %q", v.Tier, v.Reasons, tc.tier, tc.reason)
			}
		})
	}
}

// checkGoneReader: the reader itself had exited, a script host whose
// command the engine hands over from the record (Classifier.CommandLine of
// an exited view).
func checkGoneReader(t *testing.T, procs map[uint32]proc, image, cmd string, tier config.Tier, reason string) {
	t.Helper()
	world(t, procs)
	c := &Classifier{Exited: 32, CommandLine: func(pid uint32) string {
		if pid == 32 {
			return cmd
		}
		return ""
	}}
	v := c.Final(image, 32, Bait{ID: "x"}, view.Verify(image))
	if v.Tier != tier || !strings.Contains(v.Reasons[0], reason) {
		t.Fatalf("%s %q, want %s with %q", v.Tier, v.Reasons, tier, reason)
	}
}
