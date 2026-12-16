package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A change that blinds Defender is judged by the program behind the
// PowerShell or reg.exe that made it.
func TestChanger(t *testing.T) {
	const (
		psExe     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		regExe    = `C:\Windows\System32\reg.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		explorer  = `C:\Windows\explorer.exe`
		dllhost   = `C:\Windows\System32\dllhost.exe`
		mmc       = `C:\Windows\System32\mmc.exe`
		loader    = `C:\Users\bob\AppData\Local\Temp\setup_x64.exe`
		fakePS    = `C:\Users\bob\AppData\Roaming\sys\powershell.exe`
		badSys    = `C:\Windows\System32\svchostx.exe`
		ide       = `C:\Users\bob\AppData\Local\Programs\Rider\bin\rider64.exe`
		devScript = `powershell.exe -File D:\dev\exclude-builds.ps1`
	)
	jb := provenance.Result{Signed: true, Valid: true, Signer: "JetBrains s.r.o."}
	sigs := map[string]provenance.Result{psExe: ms, regExe: ms, cmdExe: ms, explorer: ms, dllhost: ms, mmc: ms, ide: jb}
	verify := func(image string) provenance.Result {
		if s, ok := sigs[image]; ok {
			return s
		}
		return unsigned
	}
	a := func(pid uint32, image string) procinfo.Ancestor { return procinfo.Ancestor{PID: pid, Image: image} }
	cases := []struct {
		name   string
		image  string
		chain  []procinfo.Ancestor
		strong bool
		pid    uint32
		ignore []config.IgnoreRule
		tier   config.Tier
		actor  string
		want   string
	}{
		{name: "unsigned writer in AppData", image: loader, tier: config.TierCritical, actor: loader, want: "nothing vouches for"},
		{name: "powershell started by an unsigned loader", image: psExe, chain: []procinfo.Ancestor{a(20, loader), a(10, explorer)},
			tier: config.TierCritical, actor: loader, want: "powershell.exe, started by setup_x64.exe"},
		{name: "reg.exe through cmd from an unsigned loader", image: regExe, chain: []procinfo.Ancestor{a(30, cmdExe), a(20, loader)},
			tier: config.TierCritical, actor: loader, want: "cmd.exe, started by setup_x64.exe"},
		{name: "a fake powershell is no go-between", image: psExe, chain: []procinfo.Ancestor{a(20, fakePS), a(10, explorer)},
			tier: config.TierCritical, actor: fakePS},
		{name: "unsigned in the Windows folder", image: badSys, tier: config.TierCritical, actor: badSys, want: "everything Windows ships is signed"},
		{name: "you at a console", image: psExe, chain: []procinfo.Ancestor{a(10, explorer)}, tier: config.TierWarn, actor: explorer, want: "most likely you"},
		{name: "Windows at work", image: mmc, tier: config.TierWarn, actor: mmc, want: "a part of Windows"},
		{name: "a signed developer tool", image: psExe, chain: []procinfo.Ancestor{a(40, ide)}, tier: config.TierWarn, actor: ide, want: "signed by JetBrains"},
		{name: "CMSTPLUA", image: psExe, chain: []procinfo.Ancestor{{PID: 50, Image: dllhost, CmdLine: dllhost + ` /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`}},
			tier: config.TierCritical, actor: dllhost, want: "CMSTPLUA"},
		{name: "unknown start", image: psExe, tier: config.TierWarn, want: "couldn't tell what started it"},
		{name: "unknown start, strong", image: psExe, strong: true, tier: config.TierCritical},
		{name: "unknown writer", image: "", tier: config.TierWarn, want: "couldn't tell which program"},
		{name: "unknown writer, strong", image: "", strong: true, tier: config.TierCritical},
		{name: "ignore rule on the loader", image: psExe, chain: []procinfo.Ancestor{a(20, loader)},
			ignore: []config.IgnoreRule{{Path: loader, Baits: []string{ChangerBait}}}, tier: config.TierInfo, actor: loader},
		{name: "a rule for other baits doesn't cover it", image: psExe, chain: []procinfo.Ancestor{a(20, loader)},
			ignore: []config.IgnoreRule{{Path: loader, Baits: []string{"chrome"}}}, tier: config.TierCritical, actor: loader},
		// (trusted from the alert about you at a console: PowerShell by its
		// exact command line)
		{name: "rule on the script, by its command line", image: psExe, chain: []procinfo.Ancestor{a(10, explorer)},
			ignore: []config.IgnoreRule{{Path: psExe, CommandLine: devScript, Baits: []string{ChangerBait}}}, tier: config.TierInfo, actor: psExe},
		{name: "rule on another script", image: psExe, chain: []procinfo.Ancestor{a(20, loader)}, pid: 98,
			ignore: []config.IgnoreRule{{Path: psExe, CommandLine: devScript, Baits: []string{ChangerBait}}}, tier: config.TierCritical, actor: loader},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Classifier{Env: env, Verify: verify, Ignore: tc.ignore, CommandLine: func(pid uint32) string {
				if pid == 99 {
					return devScript
				}
				return "powershell -enc ..."
			}}
			pid := tc.pid
			if pid == 0 {
				pid = 99
			}
			v, actor := c.Changer(tc.image, pid, verify(tc.image), tc.chain, tc.strong)
			if v.Tier != tc.tier {
				t.Fatalf("tier %v, want %v (%v)", v.Tier, tc.tier, v.Reasons)
			}
			if tc.ignore != nil && tc.tier == config.TierInfo && !v.Ignored {
				t.Fatalf("not ignored: %+v", v)
			}
			if actor.Image != tc.actor {
				t.Fatalf("actor %q, want %q", actor.Image, tc.actor)
			}
			if tc.want != "" && !strings.Contains(strings.Join(v.Reasons, " | "), tc.want) {
				t.Fatalf("reasons %q lack %q", v.Reasons, tc.want)
			}
		})
	}
}
