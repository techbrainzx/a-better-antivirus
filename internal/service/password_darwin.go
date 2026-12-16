package service

// The fake-password-window trap (see classify's prompt_darwin.go): every
// program started is reported by eslogger with its arguments, so a window
// asking for your password (osascript … with hidden answer), a check of the
// password (dscl -authonly) or a use of the keychain (security
// unlock-keychain -p …) is seen as it starts. Who is behind it decides; a
// stealer's is handed to the engine like any catch, as an access of its own
// kind (detect.OpPassword), and frozen with the chain behind it: ideally
// before the window has even appeared, so nothing can be typed into it.

import (
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/eswatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// passwordTools are the programs the trap looks at (classify.PromptOf).
var passwordTools = map[string]bool{"osascript": true, "dscl": true, "security": true, "sudo": true}

// mayBePassword is the cheap first look, on eslogger's reading goroutine.
func mayBePassword(x *eswatch.Exec) bool {
	return passwordTools[filepath.Base(x.Proc.Image)] && x.Proc.PID != uint32(os.Getpid())
}

// onPassword judges a command that may ask for or use your password, as it
// starts (x: what eslogger said; its arguments may hold the password, and
// are never written anywhere from here).
func (s *server) onPassword(x eswatch.Exec) {
	pc, ok := classify.PromptOf(x.Proc.Image, x.Args, x.Cwd)
	if !ok {
		return
	}
	pid := x.Proc.PID
	j := classify.JudgePrompt(pid, x.Proc.Image, pc.Kind)
	who := passwordWho(j, pid, x.Proc.Image)
	window := ""
	if pc.Kind == classify.PromptWindow {
		if j.Level != classify.PromptQuiet {
			classify.NoteWindow(j.Chain, who)
		}
	} else if j.Level != classify.PromptCatch {
		if w, ok := classify.LinkedWindow(j.Chain); ok {
			j.Level, window = classify.PromptCatch, w
		}
	}
	why := ""
	if len(j.Reasons) > 0 {
		why = j.Reasons[0]
	}
	late := time.Duration(0)
	if !x.Proc.Started.IsZero() {
		late = time.Since(x.Proc.Started)
	}
	switch {
	case j.Level == classify.PromptQuiet:
		s.log.Printf("password trap: %s (pid %d) %s; left alone: %s", pc.Tool, pid, pc.What, why)
		return
	case j.Level == classify.PromptWarn && pc.Kind != classify.PromptWindow:
		// A check or a keychain use you may well have typed yourself, with
		// no window before it: nothing to say.
		s.log.Printf("password trap: %s (pid %d) %s; not judged a stealer's: %s", pc.Tool, pid, pc.What, why)
		return
	}
	by := "" // (with nothing of its own behind it, who is the command itself)
	if len(j.Chain) > 1 {
		by = ", " + who
	}
	s.log.Printf("password trap: %s (pid %d) %s%s; %s (seen %v after it started)", pc.Tool, pid, pc.What, by,
		map[int]string{classify.PromptCatch: "caught", classify.PromptWarn: "said"}[j.Level], late.Round(time.Millisecond))
	what := map[classify.PromptKind]string{classify.PromptWindow: engine.PasswordWindow, classify.PromptCheck: engine.PasswordCheck,
		classify.PromptKeychain: engine.PasswordKeychain}[pc.Kind]
	p := &detect.Password{What: what, Tool: pc.Tool, Did: pc.What, Sure: j.Level == classify.PromptCatch,
		Reasons: j.Reasons, Window: window, Agent: j.Agent}
	// What's reported (and frozen first) is the command if it's still
	// running (the window), else the nearest of its own chain that is (a
	// check is over in a moment: the stealer that ran it isn't). The rest
	// of the chain is frozen with it.
	at, image := pid, x.Proc.Image
	if !procinfo.Alive(pid, 0) {
		for i, k := range j.Chain {
			if procinfo.Alive(k.PID, k.Started) {
				at, image = k.PID, j.Images[i]
				break
			}
		}
	}
	var helpers []uint32
	for _, k := range j.Chain {
		if k.PID != at && procinfo.Alive(k.PID, k.Started) {
			helpers = append(helpers, k.PID)
		}
	}
	oa := &detect.Access{Time: time.Now(), Op: detect.OpPassword, PID: at, Image: image, Helpers: helpers, Password: p}
	if !x.Proc.Started.IsZero() && at == pid {
		oa.Time = x.Proc.Started
	}
	if u, err := procinfo.UserID(at); err == nil {
		oa.UserID = u
		if n, err := strconv.ParseUint(u, 10, 32); err == nil {
			oa.User = s.userName(uint32(n))
		}
	} else {
		oa.UserID = strconv.FormatUint(uint64(x.Proc.UID), 10)
		oa.User = s.userName(x.Proc.UID)
	}
	s.eng.HandleAccess(oa)
}

// passwordWho names what is behind a window or a check, for the log and
// for the check that may follow: the farthest of its own chain (the
// stealer, or the shell it was pasted into), or the command itself.
func passwordWho(j classify.PromptVerdict, pid uint32, image string) string {
	if n := len(j.Chain); n > 1 {
		return "started by " + filepath.Base(j.Images[n-1]) + " (pid " + strconv.FormatUint(uint64(j.Chain[n-1].PID), 10) + ")"
	}
	return filepath.Base(image) + " (pid " + strconv.FormatUint(uint64(pid), 10) + ")"
}
