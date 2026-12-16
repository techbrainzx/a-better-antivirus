package provenance

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The fingerprints read from the open file are the ones codesign gives
// (CDHash and every CandidateCDHash, each processor's code).
func TestCodeDirectoryHashesAreCodesigns(t *testing.T) {
	for _, p := range []string{"/usr/bin/true", "/usr/bin/codesign", "/bin/ls",
		"/Applications/Discord.app/Contents/MacOS/Discord", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Firefox.app/Contents/MacOS/firefox"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		got, err := codeDirectoryHashes(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		out, _ := exec.Command("/usr/bin/codesign", "-dv", "--verbose=3", p).CombinedOutput()
		archs := universalArchs(string(out))
		if len(archs) == 0 {
			archs = []string{""}
		}
		for _, a := range archs {
			args := []string{"-dv", "--verbose=3"}
			if a != "" {
				args = append(args, "--arch", a)
			}
			o, _ := exec.Command("/usr/bin/codesign", append(args, p)...).CombinedOutput()
			ci := parseCodesign(string(o))
			if len(ci.cdhashes) == 0 {
				t.Fatalf("%s %s: codesign gave no fingerprint", p, a)
			}
			for _, h := range ci.cdhashes {
				if !hasString(got, h) {
					t.Errorf("%s %s: codesign's %s not among %v", p, a, h, got)
				}
			}
		}
		t.Logf("%s: %d fingerprints", p, len(got))
	}
	if _, err := codeDirectoryHashes(strings.NewReader("#!/bin/sh\necho hi\n")); err == nil {
		t.Fatal("a script had code fingerprints")
	}
}

// checkOnly is check's answer, without which file it's for.
func checkOnly(path string) Result {
	r, _ := check(path)
	return r
}
