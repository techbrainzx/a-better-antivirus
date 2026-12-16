package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "This is my scanner" covers a bait read by that program, by its exact
// path and maker (never a part of a name), only while the engine says the
// read is part of a scan (ScannerPass), only when nothing that started it
// is something ABA blames. A rule by a fingerprint alone (no maker ABA can
// check) covers nothing any more.
func TestScannerRuleCoversOnlyThatScanWhileItIsOne(t *testing.T) {
	image, signer, want, lookalike, elsewhere := scannerPlace(t)
	parent := `C:\Program Files\Launcher\run.exe`
	rule := config.IgnoreRule{Path: image, Signer: want, Scanner: true}
	hashRule := config.IgnoreRule{Path: image, SHA256: "aa", Scanner: true}
	valid := provenance.Result{Signed: true, Valid: true, Signer: signer}
	cases := []struct {
		name  string
		rule  config.IgnoreRule
		image string
		sig   provenance.Result
		pass  bool
		hash  string
		bad   bool // what started it is known malware
		want  bool
	}{
		{"its scan", rule, image, valid, true, "", false, true},
		{"not a scan (a write, a send, or after one)", rule, image, valid, false, "", false, false},
		{"another maker with the same words in its name", rule, image, provenance.Result{Signed: true, Valid: true, Signer: lookalike}, true, "", false, false},
		{"an invalid signature", rule, image, provenance.Result{Signed: true, Signer: signer}, true, "", false, false},
		{"the same maker's program elsewhere", rule, elsewhere, valid, true, "", false, false},
		{"started by known malware", rule, image, valid, true, "", true, false},
		{"by its fingerprint alone", hashRule, image, provenance.Result{}, true, "aa", false, false},
		{"by its fingerprint alone, signed too", hashRule, image, valid, true, "aa", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{tc.rule}, ScannerPass: tc.pass,
				Hash: func(string) string { return tc.hash },
				Ancestors: func(uint32) []procinfo.Ancestor {
					return []procinfo.Ancestor{{PID: 900, Image: parent}}
				},
				Known:     func(p string) (string, bool) { return "lookup", tc.bad && p == parent },
				Environ:   func(uint32) []string { return []string{"PATH=C:\\Windows"} },
				CodeFiles: func(uint32) ([]string, error) { return []string{tc.image, `C:\Windows\System32\ntdll.dll`}, nil },
			}
			v := c.Final(tc.image, 901, Bait{ID: "documents-passwords"}, tc.sig)
			if v.ByScanner != tc.want || tc.want && !v.Ignored {
				t.Fatalf("covered %v (ignored %v), want %v: %v", v.ByScanner, v.Ignored, tc.want, v.Reasons)
			}
			if got := c.SweepExempt(tc.image, 901, &tc.sig); tc.want && !got {
				t.Fatalf("its scan isn't exempt from the sweep rule")
			}
		})
	}
}

// Code slipped into your scanner (MS-3, Windows): a library loaded from a
// folder you can write to, or code ABA can't see, and the run gets no pass.
func TestScannerPassRefusesSlippedInCodeWindows(t *testing.T) {
	image, signer, want, _, _ := scannerPlace(t)
	sig := provenance.Result{Signed: true, Valid: true, Signer: signer}
	for _, tc := range []struct {
		name string
		code []string
		want bool
	}{
		{"its own code", []string{image, `C:\Windows\System32\ntdll.dll`}, true},
		{"a library from your folders", []string{image, `C:\Users\a\AppData\Local\Temp\hook.dll`}, false},
		{"code it runs can't be seen", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{{Path: image, Signer: want, Scanner: true}}, ScannerPass: true,
				Ancestors: func(uint32) []procinfo.Ancestor {
					return []procinfo.Ancestor{{PID: 900, Image: `C:\Windows\explorer.exe`}}
				},
				Environ:   func(uint32) []string { return nil },
				CodeFiles: func(uint32) ([]string, error) { return tc.code, nil },
			}
			if v := c.Final(image, 901, Bait{ID: "documents-passwords"}, sig); v.ByScanner != tc.want {
				t.Fatalf("covered %v, want %v: %v", v.ByScanner, tc.want, v.Reasons)
			}
		})
	}
}

// Started by a program nobody vouches for (MS-1, Windows: the re-check's
// borrowing case), on every run: an unsigned program in your folders,
// running or gone, or a starter ABA can't see, and the run gets no pass,
// though a signed program in Program Files is "looks legitimate" by its
// place before what started it is looked at.
func TestScannerPassNeedsAVouchedStartWindows(t *testing.T) {
	image, signer, want, _, _ := scannerPlace(t)
	sig := provenance.Result{Signed: true, Valid: true, Signer: signer}
	helper := `C:\Users\a\AppData\Local\Temp\helper.exe`
	for _, tc := range []struct {
		name  string
		chain []procinfo.Ancestor
		want  bool
	}{
		{"started by Explorer", []procinfo.Ancestor{{PID: 900, CreateTime: 9, Image: `C:\Windows\explorer.exe`}}, true},
		{"started by the service manager", []procinfo.Ancestor{{PID: 600, CreateTime: 6, Image: `C:\Windows\System32\services.exe`}}, true},
		{"started by an unsigned program in your folders", []procinfo.Ancestor{{PID: 950, CreateTime: 95, Image: helper}}, false},
		{"started by one that has exited", []procinfo.Ancestor{{PID: 950, CreateTime: 95, Image: helper, Exited: true}}, false},
		{"what started it can't be seen", []procinfo.Ancestor{{PID: 950}}, false},
		{"nothing seen", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{{Path: image, Signer: want, Scanner: true}}, ScannerPass: true,
				Ancestors: func(uint32) []procinfo.Ancestor { return tc.chain },
				Verify: func(p string) provenance.Result {
					if p == image {
						return sig
					}
					if strings.HasPrefix(strings.ToLower(p), `c:\windows\`) {
						return provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
					}
					return provenance.Result{}
				},
				Environ:   func(uint32) []string { return nil },
				CodeFiles: func(uint32) ([]string, error) { return []string{image}, nil },
			}
			if v := c.Final(image, 901, Bait{ID: "documents-passwords"}, sig); v.ByScanner != tc.want {
				t.Fatalf("covered %v, want %v: %v", v.ByScanner, tc.want, v.Reasons)
			}
		})
	}
}
