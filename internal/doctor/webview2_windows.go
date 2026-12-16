package doctor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

const webView2Check = "App window (WebView2)"

// webView2Limited: the service repaired WebView2's folder moments ago and
// waits before doing it again. Said as that, not as "couldn't check
// WebView2 ... the details say why" (the round-4 PC night).
const webView2Limited = "did not repair WebView2's folder again yet: ABA did it moments ago and waits a minute between repairs. Run `aba doctor --fix` again in a minute."

func appInstalled() bool {
	fi, err := os.Stat(paths.InstalledApp())
	return err == nil && fi.Mode().IsRegular()
}

func checkWebView2(admin bool, add func(l Level, name, detail, fix string)) {
	if !appInstalled() {
		return
	}
	resolve := appsec.ResolveRuntime
	if admin {
		// (only an administrator can see whether its files are to be
		// checked for Microsoft's signature first)
		resolve = appsec.ResolveRuntimeVerified
	}
	dir, err := resolve()
	if err == nil {
		add(OK, webView2Check, "WebView2 "+filepath.Base(dir)+" is in place, and only administrators can change it", "")
		return
	}
	re := appsec.AsRuntimeError(err)
	fix := ""
	if re.Fixable() {
		fix = "aba doctor --fix"
	}
	add(Warning, webView2Check, appsec.Doctor(err), fix)
	if re.Fixable() {
		add(Note, webView2Check, "or, in a terminal opened as administrator: "+strings.Join(appsec.FixCommands(re.Root), " && "), "")
	}
}

// fixWebView2 puts the normal Windows permissions back on WebView2's
// folder when they were opened up: ABA's service does it; when it isn't
// running, this (an administrator) does.
func fixWebView2() []string {
	if !appInstalled() {
		return nil
	}
	_, err := appsec.ResolveRuntime()
	if err == nil || !appsec.AsRuntimeError(err).Fixable() {
		return nil
	}
	appsec.MarkRuntimeSuspect(appsec.AsRuntimeError(err).Path)
	changed := 0
	res, err := appsec.AskService(svcctl.RequestWebView2Repair, 3*time.Minute)
	switch {
	case errors.Is(err, appsec.ErrNoService):
		var rep appsec.RepairReport
		rep, err = appsec.RepairRuntime()
		changed = len(rep.Changed)
	case err == nil:
		return []string{serviceLine(res)}
	}
	return []string{repairLine(err, changed)}
}

// serviceLine is what doctor --fix says about the service's answer.
func serviceLine(res appsec.RepairResult) string {
	if res.Limited {
		return webView2Limited
	}
	return repairLine(res.Err(), res.Changed)
}

// repairLine is what doctor --fix says about a repair that ended with err
// (nil: it worked, changing changed files and folders).
func repairLine(err error, changed int) string {
	if err != nil {
		return "could not put the normal Windows permissions back on WebView2's folder: " + appsec.Doctor(err)
	}
	return fmt.Sprintf("put the normal Windows permissions back on WebView2's folder (%d files and folders changed); its files are signed by Microsoft", changed)
}
