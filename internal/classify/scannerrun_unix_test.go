//go:build darwin || linux

package classify

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// scannerAt is a scanner its maker installed for everyone (macOS: a
// Developer ID app in Applications; Linux: a package's program under /opt),
// the rule "This is my scanner" saved for it, and its signature.
func scannerAt(t *testing.T) (image string, rule config.IgnoreRule, sig provenance.Result) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		image = "/Applications/ScanPro.app/Contents/MacOS/ScanPro"
		return image, config.IgnoreRule{Path: image, Signer: "(ABCDE12345)", Scanner: true},
			provenance.Result{Signed: true, Valid: true, Signer: "Example Scan Ltd (ABCDE12345)"}
	}
	image = "/opt/scanpro/bin/scanpro"
	return image, config.IgnoreRule{Path: image, Signer: "scanpro", Scanner: true},
		provenance.Result{Signed: true, Valid: true, Signer: "scanpro"}
}

// scanRun judges a bait read by the scanner (pid 80) in the world procs,
// under the scanner's pass, with its environment env and the code it runs
// (code: nil, none known).
func scanRun(t *testing.T, procs map[uint32]proc, env []string, code []string, foreign string) Verdict {
	t.Helper()
	image, rule, sig := scannerAt(t)
	p := procs[80]
	p.image = image
	setForeign(&p, foreign)
	procs[80] = p
	world(t, procs)
	base := view.Verify
	view.Verify = func(path string) provenance.Result {
		if path == image {
			return sig
		}
		return base(path)
	}
	c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{rule}, ScannerPass: true,
		Environ: func(uint32) []string { return env },
		Ancestors: func(pid uint32) (out []procinfo.Ancestor) {
			for q := procs[pid].parent; q != 0 && len(out) < 16; q = procs[q].parent {
				out = append(out, procinfo.Ancestor{PID: q, CreateTime: int64(q), Image: procs[q].image})
			}
			return out
		}}
	useCode(c, code)
	return c.Final(image, 80, Bait{ID: "documents-passwords", Secret: SecretFiles, Path: scanBaitPath}, sig)
}

// (procs with the scanner, pid 80, started by parent.)
func scanStartedBy(parent uint32, extra map[uint32]proc) map[uint32]proc {
	procs := session()
	for k, v := range extra {
		procs[k] = v
	}
	procs[80] = proc{parent: parent}
	return procs
}

var cleanEnv = []string{"HOME=/Users/a", "PATH=/usr/bin:/bin"}

func ownCode(t *testing.T) []string {
	image, _, _ := scannerAt(t)
	return []string{image, "/usr/lib/libSystem.B.dylib"}
}

// Your scanner's run is covered only when what started it is vouched for,
// on every run (MS-1): another program, nobody's, starting the approved
// scanner to read the baits for it gets no pass, and the read is judged
// as any (here: critical, for the program that started it).
func TestScannerPassNeedsAVouchedStartEveryRun(t *testing.T) {
	launcher := uint32(1)
	v := scanRun(t, scanStartedBy(launcher, nil), cleanEnv, ownCode(t), "")
	if !v.ByScanner || !v.Ignored {
		t.Fatalf("your scanner started by the system isn't covered: %v", v.Reasons)
	}
	shell := uint32(20)
	if v := scanRun(t, scanStartedBy(shell, nil), cleanEnv, ownCode(t), ""); !v.ByScanner {
		t.Fatalf("your scanner started from your own terminal isn't covered: %v", v.Reasons)
	}
	borrower := "/Users/a/Downloads/helper"
	if runtime.GOOS == "linux" {
		borrower = "/home/a/Downloads/helper"
	}
	v = scanRun(t, scanStartedBy(70, map[uint32]proc{70: {parent: shell, image: borrower}}), cleanEnv, ownCode(t), "")
	if v.ByScanner || v.Ignored {
		t.Fatalf("a program nobody vouches for borrowed your scanner's pass: %v", v.Reasons)
	}
	if v.Tier != config.TierCritical {
		t.Fatalf("the borrowing isn't judged as any start by a program nobody vouches for: %s %v", v.Tier, v.Reasons)
	}
}

// Code slipped into your scanner (MS-3): a loader setting in its
// environment, or a library loaded from a folder you can write to (Linux:
// one nobody vouches for), and the run gets no pass; nor when ABA can't
// look.
func TestScannerPassRefusesSlippedInCode(t *testing.T) {
	loader := "DYLD_INSERT_LIBRARIES=/Users/a/Library/x.dylib"
	lib := ""
	if runtime.GOOS == "linux" {
		loader, lib = "LD_PRELOAD=/home/a/.cache/libhook.so", "/home/a/.cache/libhook.so"
	}
	cases := []struct {
		name    string
		env     []string
		code    []string
		foreign string
	}{
		{"a loader setting", append(append([]string(nil), cleanEnv...), loader), ownCode(t), ""},
		{"its environment can't be seen", nil, ownCode(t), ""},
	}
	if runtime.GOOS == "linux" {
		cases = append(cases, struct {
			name    string
			env     []string
			code    []string
			foreign string
		}{"a library nobody vouches for", cleanEnv, ownCode(t), lib})
	} else {
		cases = append(cases, struct {
			name    string
			env     []string
			code    []string
			foreign string
		}{"a library from a folder you can write to", cleanEnv, append(ownCode(t), personMachO(t)), ""},
			struct {
				name    string
				env     []string
				code    []string
				foreign string
			}{"the code it runs can't be seen", cleanEnv, nil, ""})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := scanRun(t, scanStartedBy(1, nil), tc.env, tc.code, tc.foreign)
			if v.ByScanner || v.Ignored {
				t.Fatalf("covered: %v", v.Reasons)
			}
		})
	}
	// (An empty loader setting loads nothing.)
	if v := scanRun(t, scanStartedBy(1, nil), append(append([]string(nil), cleanEnv...), strings.SplitN(loader, "=", 2)[0]+"="), ownCode(t), ""); !v.ByScanner {
		t.Fatalf("an empty loader setting refused the pass: %v", v.Reasons)
	}
}

// Only that program by that maker, while it scans: not another maker with
// the same name, not elsewhere, not by a fingerprint alone (no maker ABA
// can check: dropped), not outside a scan; on Linux never a program in the
// system's tool folders, whoever owns it (MS-4).
func TestScannerPassOnlyForThatProgramAndMaker(t *testing.T) {
	image, rule, sig := scannerAt(t)
	other := provenance.Result{Signed: true, Valid: true, Signer: "Example Scan Ltd (ZZZZZ99999)"}
	if runtime.GOOS == "linux" {
		other.Signer = "scanpro-extra"
	}
	tool := "/usr/bin/rev"
	cases := []struct {
		name  string
		rule  config.IgnoreRule
		image string
		sig   provenance.Result
		pass  bool
		want  bool
	}{
		{"its scan", rule, image, sig, true, true},
		{"outside a scan", rule, image, sig, false, false},
		{"another maker", rule, image, other, true, false},
		{"elsewhere", rule, "/Applications/Other.app/Contents/MacOS/ScanPro", sig, true, false},
		{"a fingerprint alone", config.IgnoreRule{Path: image, SHA256: "aa", Scanner: true}, image, sig, true, false},
		{"a path with a pattern in it is only itself", config.IgnoreRule{Path: "/Applications/*/Contents/MacOS/ScanPro", Signer: rule.Signer, Scanner: true}, image, sig, true, false},
	}
	if runtime.GOOS == "linux" {
		cases = append(cases, struct {
			name  string
			rule  config.IgnoreRule
			image string
			sig   provenance.Result
			pass  bool
			want  bool
		}{"a system file tool (rev), its package's", config.IgnoreRule{Path: tool, Signer: "util-linux", Scanner: true}, tool,
			provenance.Result{Signed: true, Valid: true, Signer: "util-linux"}, true, false})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := scanStartedBy(1, nil)
			procs[80] = proc{parent: 1, image: tc.image}
			world(t, procs)
			c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{tc.rule}, ScannerPass: tc.pass,
				Environ: func(uint32) []string { return cleanEnv },
				Ancestors: func(uint32) []procinfo.Ancestor {
					return []procinfo.Ancestor{{PID: 1, CreateTime: 1, Image: procs[1].image}}
				}}
			useCode(c, []string{tc.image})
			v := c.Final(tc.image, 80, Bait{ID: "documents-passwords", Secret: SecretFiles, Path: scanBaitPath}, tc.sig)
			if v.ByScanner != tc.want {
				t.Fatalf("covered %v, want %v: %v", v.ByScanner, tc.want, v.Reasons)
			}
			if got := c.SweepExempt(tc.image, 80, &tc.sig); got != tc.want {
				t.Fatalf("sweep-exempt %v, want %v", got, tc.want)
			}
		})
	}
}
