package engine

// Developer keys in "Protect my real data": SSH keys, cloud keys, registry
// tokens.
//
// Read one at a time they stay out of the guard, as before (Guarded): the
// person's own unsigned tools (a deploy script, a build in a virtualenv)
// read ~/.ssh and ~/.aws all day, and the judge would freeze them. A real
// cloud-key stealer (a Node.js script unpacked in Downloads, 2026-12-10's
// offline run) read SSH, AWS and Google Cloud keys in 8 ms and nothing
// stopped it. So, decided that night:
//
//   - A program from where stealers come from (devFrom: run from the
//     Downloads folder, a temporary folder, where archives are unpacked to
//     be run, a folder marked untrusted, or a file with a download mark;
//     for a script host the script decides, and the scripts of the hosts
//     that ran it), that the judge rates critical and that isn't about the
//     person (clearCut: not typed at a terminal, not a coding agent, not
//     your rule), reading three or more different kinds of developer
//     secrets within realSpreadWindow, or two kinds and any app's secrets
//     the guard already watches (a browser, a wallet, a chat app), is
//     judged like a program going through several apps' secrets: frozen
//     and cut off, at the standard level and above.
//   - Anything else reading them is what it was: a line in the log. One
//     kind alone, any number of kinds by an installed or trusted program,
//     a command typed at a terminal, a coding agent at work, a tool in your
//     own folders.
//   - No decoys under the names ssh, git, aws or gcloud read by themselves
//     (id_rsa, ~/.aws/credentials…): a fake key there would change how your
//     own tools behave.
//
// Backup tools and search indexers, which read everything, are spared the
// way the rule about several apps' secrets spares them: installed
// software isn't rated critical, and only a critical verdict counts.

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// devWords are the kinds in English words (the app has its own, in every
// language: caught.dev.<kind>).
var devWords = map[string]string{
	"ssh": "SSH keys", "aws": "AWS keys", "gcloud": "Google Cloud keys", "azure": "Azure login",
	"kube": "Kubernetes login", "docker": "Docker login", "npm": "npm tokens", "pypi": "PyPI tokens", "cargo": "Cargo tokens",
	"git": "saved git passwords", "gpg": "GnuPG private keys",
}

// devAlone is how many kinds of developer secrets make a stealer by
// themselves; devWithApp how many with an app's secrets too.
const (
	devAlone   = 3
	devWithApp = 2
)

// DevKind is the kind of developer secret st holds ("" if it isn't one).
func DevKind(st baits.Store) string {
	if st.Kind != baits.StoreKeys {
		return ""
	}
	return baits.DeveloperKind(st.ID) // (docker-config@snap: Docker's)
}

// devFrom says where a reader of developer keys came from, when it's where
// stealers come from: "untrusted", "downloads", "temp" or "downloaded";
// "" when it isn't (your own folders, installed software).
func (e *Engine) devFrom(cls *classify.Classifier, oa *detect.Access, image string) string {
	pid := oa.PID
	if cls.IsUntrusted(image, pid) {
		return "untrusted"
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	var u config.UserInfo
	if cfg != nil {
		u = cfg.User
	}
	files := []string{image}
	if classify.ScriptHost(filepath.Base(image)) {
		// (python, node, bash: what it runs is the program. Its own file
		// still counts: a program merely named node, in Downloads, is from
		// Downloads, whatever it was given to run.)
		files = append(files, e.scriptsBehind(oa, image)...)
	}
	for _, f := range files {
		if w := dropPlace(u, f); w != "" {
			return w
		}
	}
	if cls.Downloaded != nil {
		for _, f := range files {
			if cls.Downloaded(f) {
				return "downloaded"
			}
		}
	}
	return ""
}

// scriptsBehind are the scripts a script host runs: its own, and those of
// the script hosts that started it (bash running a script that runs node),
// as far as they're known.
func (e *Engine) scriptsBehind(oa *detect.Access, image string) []string {
	pid := oa.PID
	var out []string
	if oa.Exited {
		// Gone (see exitedReader): nothing is read off its PID, perhaps
		// someone else's by now. Its command line from the record, and
		// those of what started it.
		if s := scriptArg(e.Ops.RecordedCommandLine(pid, oa.Created)); s != "" {
			out = append(out, s)
		}
	} else {
		if s := classify.HostedScript(pid, image); s != "" {
			out = append(out, s)
		}
		if s, _ := classify.ScriptBehindTool(pid, image, false); s != "" {
			out = append(out, s)
		}
		if s := scriptArg(e.Ops.CommandLine(pid)); s != "" {
			out = append(out, s)
		}
	}
	for i, a := range e.readerAncestors(oa) {
		if i == 3 || a.Image == "" || !classify.ScriptHost(filepath.Base(a.Image)) {
			break
		}
		cl := a.CmdLine
		if !a.Exited && cl == "" {
			cl = e.Ops.CommandLine(a.PID)
		}
		if s := scriptArg(cl); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// readerAncestors are what started the reader of oa: the running ones,
// or for a reader that had ended (exitedReader), what the record says
// started it (exitedAncestors), with the command lines it kept.
func (e *Engine) readerAncestors(oa *detect.Access) []procinfo.Ancestor {
	if oa.Exited && oa.Created != 0 {
		c, _ := reportSure(e.exitedAncestors(oa.PID, oa.Created)) // (procinfo.ReportOnly)
		return c
	}
	return e.Ops.Ancestors(oa.PID)
}

// readerCT is when the reader of oa started: as the record says for one
// that had ended, as the system says for one running.
func readerCT(ops Ops, oa *detect.Access) int64 {
	if oa.Exited && oa.Created != 0 {
		return oa.Created
	}
	return ops.CreateTime(oa.PID)
}

// scriptArg is the script a script host's command line runs: its first
// argument that isn't an option, when it's a full path ("" for python -c,
// node -e, bash -c: no file).
func scriptArg(line string) string {
	args := cmdline.Args(line)
	for _, a := range args[min(1, len(args)):] {
		if strings.HasPrefix(a, "-") || (runtime.GOOS == "windows" && strings.HasPrefix(a, "/")) {
			continue
		}
		if filepath.IsAbs(a) {
			return a
		}
		return ""
	}
	return ""
}

// dropPlace says whether p is in the Downloads folder ("downloads") or a
// temporary folder, where archives are unpacked to be run ("temp").
func dropPlace(u config.UserInfo, p string) string {
	if p == "" || !filepath.IsAbs(p) {
		return ""
	}
	// (The same folder named another way, on either side: see paths.Plain.)
	p = paths.Plain(p)
	if u.Downloads != "" && paths.Under(p, paths.Plain(u.Downloads)) {
		return "downloads"
	}
	for _, d := range tempDirs(u) {
		if paths.Under(p, paths.Plain(d)) {
			return "temp"
		}
	}
	return ""
}

func tempDirs(u config.UserInfo) []string {
	switch runtime.GOOS {
	case "windows":
		out := []string{`C:\Windows\Temp`}
		if u.LocalAppData != "" {
			out = append(out, filepath.Join(u.LocalAppData, "Temp"))
		}
		return out
	case "darwin":
		return []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders"}
	}
	return []string{"/tmp", "/var/tmp", "/dev/shm", "/run/user"}
}

// devCaught says whether what a reader read in the window (the apps' and
// the developer secrets' kinds, this read's included) is a stealer's.
func devCaught(apps, devs int) bool {
	return devs >= devAlone || (devs >= devWithApp && apps >= 1)
}

// withinWords is how long a catch took, in words: "within a second", "within 3
// seconds".
func withinWords(d time.Duration) string {
	if d < time.Second {
		return "within a second"
	}
	s := int((d + time.Second - 1) / time.Second)
	if s >= 120 {
		return fmt.Sprintf("within %d minutes", s/60)
	}
	return fmt.Sprintf("within %d seconds", s)
}

// fromWords is where a reader came from, for a sentence: "A program from
// your Downloads folder".
func fromWords(from string) string {
	switch from {
	case "downloads":
		return "A program from your Downloads folder"
	case "temp":
		return "A program from a temporary folder"
	case "untrusted":
		return "A program from a folder you marked untrusted"
	case "downloaded":
		return "A program you downloaded"
	}
	return "A program nobody vouches for"
}
