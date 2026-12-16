package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// Every answer to an alert (It's mine, Let it run, Kill it, Not mine) is
// one plain line in the service's log, whichever way it came (the app,
// the alert's popup, the aba command typed): what was answered, how, and
// exactly what ABA remembered, if anything. The command lines in it are
// the alert's, already without passwords (procinfo.RedactSecrets).

// popupMode: the alert's popup ran this command (its buttons pass --popup;
// the app passes --json).
var popupMode bool

// popupFlag is the hidden flag the popup's buttons pass.
const popupFlag = "popup"

func answerRoute() string {
	switch {
	case popupMode:
		return "the alert's popup"
	case jsonMode && !publicInvocation():
		return "the app"
	}
	return "the aba command"
}

// answerLog writes one line to the service's log (a variable for tests).
var answerLog = func(line string) {
	if testing.Testing() {
		return
	}
	logx.New(paths.LogFile(), false).Printf("%s", line)
}

// logAnswer logs an answer: what (It's mine…), on which alert, and what
// came of it.
func logAnswer(what, alertID, program, result string) {
	if program != "" {
		program = " (" + program + ")"
	}
	answerLog(fmt.Sprintf("answer: %s on alert %s%s, from %s: %s", what, alertID, program, answerRoute(), result))
}

// remembered is what a trust rule remembers, in full, for the log.
func remembered(r config.IgnoreRule) string {
	parts := []string{"remembered " + r.Path}
	if r.CommandLine != "" {
		parts = append(parts, "command "+fmt.Sprintf("%q", r.CommandLine))
	}
	if r.Starter != "" {
		s := "started by " + r.Starter
		if r.StarterSHA256 != "" {
			s += " (fingerprint " + r.StarterSHA256 + ")"
		}
		parts = append(parts, s)
	}
	parts = append(parts, trust.Describe(r, baitNames()))
	return strings.Join(parts, "; ")
}

// reportWords is what an answer did, from its report, in one line.
func reportWords(rep *respond.Report, err error) string {
	var parts []string
	if rep != nil {
		parts = append(parts, rep.Lines...)
		for _, e := range rep.Errors {
			parts = append(parts, "failed: "+e)
		}
	}
	if err != nil {
		parts = append(parts, "error: "+err.Error())
	}
	if len(parts) == 0 {
		return "nothing to undo"
	}
	return strings.Join(parts, "; ")
}

// exeOf is the program of alert id, "" when it can't be read.
func exeOf(id string) string {
	if a, err := alerts.Load(id); err == nil && a.Process != nil {
		return answerName(a)
	}
	return ""
}

// answerName is the alert's program as its headline names it: the script
// a tool ran for (backup.ps1 running Robocopy.exe), else the program.
func answerName(a *alerts.Alert) string {
	exe := a.ExeName()
	if i := strings.LastIndexAny(exe, `\/`); i >= 0 {
		exe = exe[i+1:] // (an alert from another system: either separator)
	}
	if n := a.ShownName(); n != exe && n != a.ExeName() {
		return n + " running " + exe
	}
	return exe
}
