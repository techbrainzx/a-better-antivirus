package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	webView2Exe = `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.45\msedgewebview2.exe`
	otherApp    = `C:\Program Files\Some Vendor\vendor-app.exe`
)

func stubWebViewRoots(t *testing.T) {
	old := webViewRoots
	webViewRoots = func() []string { return []string{`C:\Program Files (x86)`, `C:\Program Files`} }
	t.Cleanup(func() { webViewRoots = old })
}

// webViewTree is the app (pid 6448) the service registered, its WebView2's
// browser process (7392) and a helper under that (7400), as Windows' running
// tree names them.
func webViewTree(t *testing.T, e *Engine, ops *realOps, register bool, parentImage string) {
	t.Helper()
	ms := provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
	ops.images[6448] = parentImage
	ops.images[7392] = webView2Exe
	ops.images[7400] = webView2Exe
	ops.sigs[webView2Exe] = ms
	ops.parents = map[uint32][]procinfo.Ancestor{
		7392: {{PID: 6448, Image: parentImage, CreateTime: 64480}},
		7400: {{PID: 7392, Image: webView2Exe, CreateTime: 73920}, {PID: 6448, Image: parentImage, CreateTime: 64480}},
	}
	ops.cmds = map[uint32]string{7392: `"` + webView2Exe + `" --embedded-browser-webview=1 --webview-exe-name=aba-app.exe`}
	if register {
		e.RegisterOwn(6448, ops.CreateTime(6448))
	}
}

// Check the identity of the WebView2 process and its parent before trusting a read.
func TestTheRegisteredAppsWebView2IsABAsApp(t *testing.T) {
	stubWebViewRoots(t)
	for _, pid := range []uint32{7392, 7400} {
		e, ops, _ := realLevel(t, config.RealDataStandard)
		webViewTree(t, e, ops, true, installedApp)
		e.HandleRealRead(realStoreRead(t, "chrome-profile", pid, webView2Exe, `Default\Login Data`))
		if len(ops.alerts()) != 0 || len(ops.suspended) != 0 {
			t.Fatalf("the app's WebView2 (pid %d) at Chrome's Login Data: alerts %+v, suspended %v", pid, ops.alerts(), ops.suspended)
		}
	}
}

// What stays: a WebView2 any other app embeds, one under an aba-app.exe the
// service didn't register (whatever its command line says), a copy of
// msedgewebview2.exe elsewhere, and one not signed by Microsoft are judged
// like any program.
func TestOtherWebView2sAreStillJudged(t *testing.T) {
	stubWebViewRoots(t)
	copied := `C:\Users\bob\AppData\Local\Temp\x\158.0.4370.45\msedgewebview2.exe`
	for name, c := range map[string]struct {
		register bool
		parent   string
		image    string
		unsigned bool
	}{
		"another app's":      {true, otherApp, webView2Exe, false},
		"unregistered app's": {false, installedApp, webView2Exe, false},
		"a copy elsewhere":   {true, installedApp, copied, false},
		"not Microsoft's":    {true, installedApp, webView2Exe, true},
	} {
		t.Run(name, func(t *testing.T) {
			e, ops, _ := realLevel(t, config.RealDataStandard)
			webViewTree(t, e, ops, false, c.parent)
			if c.register && c.parent == otherApp {
				e.RegisterOwn(9999, ops.CreateTime(9999)) // (ABA's app runs, elsewhere)
			} else if c.register {
				e.RegisterOwn(6448, ops.CreateTime(6448))
			}
			ops.images[7392] = c.image
			if c.unsigned {
				ops.sigs[webView2Exe] = provenance.Result{Error: "not signed"}
			} else {
				ops.sigs[c.image] = provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
			}
			e.HandleRealRead(realStoreRead(t, "chrome-profile", 7392, c.image, `Default\Login Data`))
			if len(ops.alerts()) == 0 && len(ops.suspended) == 0 {
				t.Fatalf("%s WebView2 at Chrome's Login Data went unsaid (logs %v)", name, ops.logs)
			}
		})
	}
}

// At a bait too (what the app itself gets there: step 31).
func TestTheRegisteredAppsWebView2AtABait(t *testing.T) {
	stubWebViewRoots(t)
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	const app, wv = 5100, 5200
	f.images[app], f.images[wv] = installedApp, webView2Exe
	f.elevated[app], f.elevated[wv] = true, true
	f.sigs[webView2Exe] = provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
	f.parents[wv] = []procinfo.Ancestor{{PID: app, Image: installedApp, CreateTime: f.CreateTime(app)}}
	e.RegisterOwn(app, f.CreateTime(app))
	if ok, why := e.DecideInstantWhy(wv, desktopBait); ok || !strings.Contains(why, "ABA itself") {
		t.Fatalf("the app's WebView2 at a bait: freeze=%v (%s)", ok, why)
	}
	// Not elevated under the elevated app: not its WebView2.
	f.elevated[wv] = false
	if _, why := e.DecideInstantWhy(wv, desktopBait); strings.Contains(why, "ABA itself") {
		t.Fatalf("a not-elevated WebView2 under the elevated app was let go: %s", why)
	}
}

type uacOps struct {
	*realOps
	uac map[uint32]bool
}

func (u uacOps) UACElevated(pid uint32) bool { return u.uac[pid] }
func (u uacOps) OwnAppFile(p string) bool    { return paths.Same(p, paths.InstalledApp()) }

// Check the identity of the WebView2 process and its parent before trusting a read.
func realAppEnv(started bool) []string {
	if !started {
		return []string{`PATH=C:\Windows`, "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER=", "WEBVIEW2_USER_DATA_FOLDER=",
			"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=", "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE=0", "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER="}
	}
	return []string{`PATH=C:\Windows`,
		`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER=C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.45`,
		`WEBVIEW2_USER_DATA_FOLDER=` + paths.AppWebViewRoot() + `\S-1-5-21-441295628-4008328046-1664703509-1000-1-8b0bb45499324f30da74b80291586de4`,
		"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--disable-features=msSmartScreenProtection",
		"WEBVIEW2_RELEASE_CHANNEL_PREFERENCE=0", "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER="}
}

// stubEnviron gives every process the real app's environment, with set's
// entries put in place of (or added to) those of the same name for the
// processes in pids (all, when pids is empty).
func stubEnviron(t *testing.T, set []string, pids ...uint32) {
	old := procEnviron
	procEnviron = func(pid uint32) []string {
		env := realAppEnv(true)
		hit := len(pids) == 0
		for _, p := range pids {
			hit = hit || p == pid
		}
		if !hit {
			return env
		}
		for _, kv := range set {
			name, _, _ := strings.Cut(kv, "=")
			replaced := false
			for i, e := range env {
				if n, _, _ := strings.Cut(e, "="); strings.EqualFold(n, name) {
					env[i], replaced = kv, true
				}
			}
			if !replaced {
				env = append(env, kv)
			}
		}
		return env
	}
	t.Cleanup(func() { procEnviron = old })
}

// The tester's app at 0292 wasn't opened for an alert: Win+R aba-app.exe,
// then "Open ABA" (UAC). The service never registered it. The installed app,
// its own file, running with the elevated half of a UAC split token anchors
// its WebView2 the same way; an app not elevated that way (UAC off, the
// locked view), or another file named aba-app.exe, doesn't. A WebView2 with
// a debugging port never counts.
func TestTheUACOpenedAppsWebView2IsABAsApp(t *testing.T) {
	stubWebViewRoots(t)
	stubEnviron(t, nil)
	app := paths.InstalledApp()
	for name, c := range map[string]struct {
		parent string
		uac    bool
		cmd    string
		own    bool
	}{
		"opened through UAC":    {app, true, "", true},
		"not elevated that way": {app, false, "", false},
		"another aba-app.exe":   {`C:\Users\bob\Downloads\aba-app.exe`, true, "", false},
		"a debugging port":      {app, true, ` --remote-debugging-port=9222`, false},
	} {
		t.Run(name, func(t *testing.T) {
			ro := newRealOps()
			e := New(uacOps{ro, map[uint32]bool{6448: c.uac}}, 1)
			cfg := config.Default()
			cfg.User = realUser()
			cfg.SetRealDataLevel(config.RealDataStandard)
			e.Configure(cfg, config.NewState())
			webViewTree(t, e, ro, false, c.parent)
			ro.cmds[7392] += c.cmd
			e.HandleRealRead(realStoreRead(t, "chrome-profile", 7392, webView2Exe, `Default\Login Data`))
			if told := len(ro.alerts()) != 0 || len(ro.suspended) != 0; told == c.own {
				t.Fatalf("%s: told=%v, want own=%v (alerts %+v)", name, told, c.own, ro.alerts())
			}
		})
	}
}

// uacWrap adds the service's UAC answers to any Ops (step 31's fakeOps).
type uacWrap struct {
	Ops
	uac map[uint32]bool
}

func (u uacWrap) UACElevated(pid uint32) bool { return u.uac[pid] }
func (u uacWrap) OwnAppFile(p string) bool    { return paths.Same(p, paths.InstalledApp()) }

// The app itself, opened through UAC ("Open ABA", the Start menu, the tray:
// how most people open it, and the tester's app at 0292), is ABA's own as
// the service-registered one is: never judged at a caught bait or at your
// real data. Controls: a copy elsewhere, the installed file started not
// elevated through UAC (by another program, or with UAC off), a debugging
// switch, a WEBVIEW2_* value that could steer its WebView2: judged as
// before. The app's own WEBVIEW2_* entries (realAppEnv) never count against
// it: it always has them.
func TestTheUACOpenedAppIsABAsOwnAtABait(t *testing.T) {
	app := paths.InstalledApp()
	stubWebViewRoots(t)
	for name, c := range map[string]struct {
		image string
		uac   bool
		cmd   string
		env   []string
		own   bool
	}{
		"opened through UAC":                  {app, true, "", nil, true},
		"opened through UAC, before WebView2": {app, true, "", realAppEnv(false), true},
		"a copy elsewhere":                    {`C:\Users\bob\Downloads\aba-app.exe`, true, "", nil, false},
		"not elevated through UAC":            {app, false, "", nil, false},
		"a debugging switch":                  {app, true, ` --remote-debugging-port=9222`, nil, false},
		"a debugging port in the arguments":   {app, true, "", []string{"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222"}, false},
		"another argument":                    {app, true, "", []string{"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--disable-features=msSmartScreenProtection --load-extension=C:\\x"}, false},
		"a script debugger pipe":              {app, true, "", []string{`WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER=\\.\pipe\x`}, false},
		"another channel":                     {app, true, "", []string{"WEBVIEW2_RELEASE_CHANNEL_PREFERENCE=1"}, false},
		"another runtime folder":              {app, true, "", []string{`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER=C:\Users\bob\rt`}, false},
		"another profile folder":              {app, true, "", []string{`WEBVIEW2_USER_DATA_FOLDER=C:\Users\bob\AppData\Local\x`}, false},
		"an unknown WEBVIEW2_* name":          {app, true, "", []string{"WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER=1"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			e, f := setup("balanced")
			e.cfg.InstantFreeze = true
			const pid = 5300
			f.images[pid], f.elevated[pid] = c.image, true
			f.cmdlines[pid] = `"` + c.image + `"` + c.cmd
			e.Ops = uacWrap{f, map[uint32]bool{pid: c.uac}}
			stubEnviron(t, c.env, pid)
			frozen, why := e.DecideInstantWhy(pid, desktopBait)
			if got := strings.Contains(why, "ABA itself"); got != c.own {
				t.Fatalf("%s at a bait: ABA itself=%v, want %v (%s)", name, got, c.own, why)
			}
			e.HandleAccess(ev(pid, c.image, desktopBait, 1))
			if told := frozen || len(f.saved) != 0 || len(f.suspended) != 0; told == c.own {
				t.Fatalf("%s at a bait: told=%v, want own=%v (%s; alerts %d, suspended %v)", name, told, c.own, why, len(f.saved), f.suspended)
			}
		})
	}
}

func TestTheUACOpenedAppIsABAsOwnAtARealStore(t *testing.T) {
	stubWebViewRoots(t)
	app := paths.InstalledApp()
	for name, c := range map[string]struct {
		image string
		uac   bool
		own   bool
	}{
		"opened through UAC":       {app, true, true},
		"a copy elsewhere":         {`C:\Users\bob\Downloads\aba-app.exe`, true, false},
		"not elevated through UAC": {app, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			stubEnviron(t, nil)
			ro := newRealOps()
			e := New(uacOps{ro, map[uint32]bool{6448: c.uac}}, 1)
			cfg := config.Default()
			cfg.User = realUser()
			cfg.SetRealDataLevel(config.RealDataStandard)
			e.Configure(cfg, config.NewState())
			ro.images[6448] = c.image
			e.HandleRealRead(realStoreRead(t, "chrome-profile", 6448, c.image, `Default\Login Data`))
			if told := len(ro.alerts()) != 0 || len(ro.suspended) != 0; told == c.own {
				t.Fatalf("%s at Chrome's Login Data: told=%v, want own=%v (alerts %+v)", name, told, c.own, ro.alerts())
			}
		})
	}
}

// rightsOps is uacOps with the rights each process runs with.
type rightsOps struct {
	uacOps
	elev map[uint32]bool
}

func (r rightsOps) Elevated(pid uint32) bool { return r.elev[pid] }

// The Windows machine, round 3 (2026-12-15): the elevated app's WebView2
// runs at medium integrity. It gets no pass as ABA's own (the person's
// programs can put code into it): a read the Security log reports is
// judged as any program's. It is still the app's WebView2 for the fast
// watch's opens (OwnWebViewLook, the service's fastwatch.go), and only it:
// another app's, one under an app not opened through UAC or registered, a
// copy elsewhere, one with a debugging switch, or under an app with a
// WEBVIEW2_* value that steers it, is not.
func TestTheOwnAppsMediumWebView2(t *testing.T) {
	stubWebViewRoots(t)
	app := paths.InstalledApp()
	copied := `C:\Users\bob\AppData\Local\Temp\x\158.0.4370.45\msedgewebview2.exe`
	for name, c := range map[string]struct {
		parent   string
		uac, reg bool
		image    string
		cmd      string
		env      []string
		look     bool
	}{
		"opened through UAC":        {app, true, false, webView2Exe, "", nil, true},
		"registered by the service": {app, false, true, webView2Exe, "", nil, true},
		"another app's":             {otherApp, true, true, webView2Exe, "", nil, false},
		"an app not opened by UAC":  {app, false, false, webView2Exe, "", nil, false},
		"a copy elsewhere":          {app, true, false, copied, "", nil, false},
		"a debugging switch":        {app, true, false, webView2Exe, " --remote-debugging-port=9222", nil, false},
		"a steering value":          {app, true, false, webView2Exe, "", []string{"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			stubEnviron(t, c.env, 6448)
			ro := newRealOps()
			e := New(rightsOps{uacOps{ro, map[uint32]bool{6448: c.uac}}, map[uint32]bool{6448: true}}, 1)
			cfg := config.Default()
			cfg.User = realUser()
			cfg.SetRealDataLevel(config.RealDataStandard)
			e.Configure(cfg, config.NewState())
			webViewTree(t, e, ro, false, c.parent)
			if c.reg && c.parent == otherApp {
				e.RegisterOwn(9999, ro.CreateTime(9999)) // (ABA's app runs, elsewhere)
			} else if c.reg {
				e.RegisterOwn(6448, ro.CreateTime(6448))
			}
			ro.images[7392] = c.image
			ro.sigs[c.image] = provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
			ro.cmds[7392] += c.cmd
			if got := e.OwnWebViewLook(7392); got != c.look {
				t.Fatalf("OwnWebViewLook = %v, want %v", got, c.look)
			}
			// A read (the Security log's report): judged as any program's.
			e.HandleRealRead(realStoreRead(t, "chrome-profile", 7392, c.image, `Default\Login Data`))
			if len(ro.alerts()) == 0 && len(ro.suspended) == 0 {
				t.Fatalf("a read by the medium WebView2 went unsaid (logs %v)", ro.logs)
			}
		})
	}
}
