package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/pehash"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// appReady reports whether the desktop app can open: it's installed (in the
// admin-only install folder) and the machine-wide WebView2 runtime it pins
// to is there.
func appReady() error {
	fi, err := os.Stat(paths.InstalledApp())
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s isn't a file", paths.InstalledApp())
	}
	_, err = appsec.ResolveRuntime()
	return err
}

// backgroundWindow: on Windows an open app finds a new alert on its own next look
// (History, Home); asking it to show one means starting it again, which
// brings it forward over what the person is doing (see mildWarning). So
// where the app is installed, nothing here: the notification says it. False
// without the app: the caller shows its popup as before.
func (s *server) backgroundWindow(a *alerts.Alert) bool {
	return appReady() == nil
}

// openAlertWindow opens the desktop app on alert a on every signed-in desktop: as
// the person's administrator self (their elevated token, no prompt), or, for
// someone who isn't an administrator, as themselves (the app then shows its
// locked view: an administrator needs to decide). Only the alert's ID goes
// to the app; it reads the alert itself. It reports whether the app started
// somewhere; if not, the caller shows the popup instead.
//
// Started isn't shown: the app can still fail (its guard refusing after a
// WebView2 update, say). So for each session it started in, it's watched in
// the background (nothing here waits) until it says it showed its window;
// if it ends any other way, or an elevated one stays silent too long,
// fallback(session) shows the person the popup there instead.
func (s *server) openAlertWindow(a *alerts.Alert, fallback func(session uint32)) bool {
	if err := appReady(); err != nil {
		return false
	}
	// A marker left from opening this alert before (the background check opens it again).
	if old, err := filepath.Glob(filepath.Join(paths.AppDir(), "shown-*-"+a.ID)); err == nil {
		for _, f := range old {
			os.Remove(f)
		}
	}
	launched, err := session.LaunchAppVisibleTo(audienceOf(a).visible, paths.InstalledApp(), "--alert", a.ID, "--from-service")
	for _, l := range launched {
		if l.Pick == session.PickLinked && s.eng != nil {
			// ABA itself while it runs (engine's own.go: by its process
			// number and start time, never by its file): started here,
			// from the admin-only install folder, with the linked
			// (elevated) twin of the person's filtered token, which their
			// ordinary programs can't put code into. Not with their own
			// token: a standard user's locked view, or an account with
			// UAC off, where any program of theirs runs with the same
			// rights as the app and could. (The final Windows run,
			// 2026-12-15: the app was judged at the baits it looked at,
			// and frozen once.)
			s.eng.RegisterOwn(l.PID, s.CreateTime(l.PID))
		}
		s.log.Printf("desktop app: opened for alert %s in session %d (pid %d, %s)%s", a.ID, l.Session, l.PID, l.Pick, afterFreeze(a))
		go s.safe("desktop app watch", func() {
			defer l.Close()
			marker := paths.AppShownFile(l.Session, a.ID)
			shown := func() bool { _, err := os.Lstat(marker); return err == nil }
			ok := waitAppShown(l, shown, l.Pick.Elevated(), true, appShowTimeout, 100*time.Millisecond, time.Sleep)
			if ok && shown() {
				// (an app open already: the open request was left for it, which it takes at once)
				s.log.Printf("desktop app: alert %s shown in session %d%s", a.ID, l.Session, afterFreeze(a))
			}
			os.Remove(marker)
			if !ok {
				_, code := l.Exited()
				s.log.Printf("desktop app: didn't show alert %s in session %d (exit code %d): the popup instead", a.ID, l.Session, code)
				fallback(l.Session)
			}
		})
	}
	if err != nil {
		s.log.Printf("desktop app: %v", err)
	}
	return len(launched) > 0
}

// UACElevated reports whether pid runs with the elevated half of a UAC
// split token (procinfo.UACElevated): the engine's anchor for the WebView2
// of ABA's app opened through UAC (engine's ownwebview.go).
func (s *server) UACElevated(pid uint32) bool { return procinfo.UACElevated(pid) }

func (s *server) OwnAppFile(path string) bool {
	app := paths.InstalledApp()
	return app != "" && paths.Same(path, app) && appsec.CheckAdminOnly(app) == nil && appsec.CheckAdminOnly(filepath.Dir(app)) == nil &&
		appDigestOK(app, install.ExpectedApp())
}

// appDigest: the installed app's last digest check, kept while the file's
// size and time stay the same (it is about 15 MB).
var appDigest struct {
	sync.Mutex
	size int64
	mod  time.Time
	want string
	ok   bool
}

// appDigestOK reports whether the program at app has the digest want
// (true when want is "").
func appDigestOK(app, want string) bool {
	if want == "" {
		return true
	}
	fi, err := os.Stat(app)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 128<<20 {
		return false
	}
	appDigest.Lock()
	defer appDigest.Unlock()
	if appDigest.want == want && appDigest.size == fi.Size() && appDigest.mod.Equal(fi.ModTime()) {
		return appDigest.ok
	}
	data, err := os.ReadFile(app)
	ok := false
	if err == nil {
		d, derr := pehash.Digest(data)
		ok = derr == nil && strings.EqualFold(d, want)
	}
	appDigest.size, appDigest.mod, appDigest.want, appDigest.ok = fi.Size(), fi.ModTime(), want, ok
	return ok
}

// afterFreeze is ", N ms after the freeze" for the log (the bait's time plus
// how long the freeze took: alert.LatencyMS), or "" when not frozen: how long
// the person waits for the catch window (test 2026-12-10: 1.05-2.39 s).
func afterFreeze(a *alerts.Alert) string {
	if len(a.Baits) == 0 || a.LatencyMS <= 0 || a.Baits[0].Time.IsZero() {
		return ""
	}
	at := a.Baits[0].Time.Add(time.Duration(a.LatencyMS) * time.Millisecond)
	return fmt.Sprintf(", %d ms after the freeze", time.Since(at).Milliseconds())
}

var webView2Repair struct {
	sync.Mutex
	repairWindow
}

// repairWebView2 puts the normal Windows permissions back on the WebView2
// runtime's folder, logs what it changed, and leaves the result for whoever
// asked (the app, `aba doctor`).
func (s *server) repairWebView2() {
	r := &webView2Repair
	if !r.TryLock() {
		s.log.Printf("WebView2 repair: already running; asked again")
		return // the running one leaves its result
	}
	defer r.Unlock()
	now := time.Now()
	if !r.allow(now) {
		s.log.Printf("WebView2 repair: asked too often (%d in the last hour); not repeated", len(r.runs))
		appsec.WriteRepairResult(appsec.RepairResult{At: now, Limited: true, Kind: appsec.KindOther,
			Error: "ABA was asked to do this moments ago. Wait a minute and try again."})
		return
	}
	s.log.Printf("WebView2 repair: asked; putting the normal Windows permissions back on WebView2's folder")
	rep, err := appsec.RepairRuntime()
	const show = 40
	for i, p := range rep.Changed {
		if i == show {
			s.log.Printf("WebView2 repair: ... and %d more", len(rep.Changed)-show)
			break
		}
		s.log.Printf("WebView2 repair: owner and permissions reset on %s", p)
	}
	if err != nil {
		s.log.Printf("WebView2 repair: %s: %d of what it looked at changed, then: %v", rep.Root, len(rep.Changed), err)
	} else {
		s.log.Printf("WebView2 repair: done: %s (%d looked at, %d changed); the runtime checks out and is signed by Microsoft", rep.Root, rep.Checked, len(rep.Changed))
	}
	if werr := appsec.WriteRepairResult(appsec.ResultFor(rep, err)); werr != nil {
		s.log.Printf("WebView2 repair: couldn't leave the result: %v", werr)
	}
}

func (s *server) deliver(a *alerts.Alert, b []byte) {
	popupIn := func(sess uint32) {
		if err := s.popupIn(sess, a, popupAlert, b); err != nil {
			s.log.Printf("desktop notify (session %d): %v", sess, err)
		}
	}
	if mildWarning(a) && s.backgroundWindow(a) {
		s.toast(a)
		return
	}
	if !(!a.Test && a.Tier == config.TierInfo) && s.openAlertWindow(a, popupIn) {
		s.toast(a)
		return
	}
	s.showPopup(a, b)
}
