package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

const (
	ownWV      = 5200 // the WebView2 of ABA's own app, by the engine's rule
	otherWV    = 5300 // a WebView2 that isn't (another app's, a debugging switch, a steering value)
	wvImage    = `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.45\msedgewebview2.exe`
	chromeData = `C:\Users\bob\AppData\Local\Google\Chrome\User Data`
)

// wvServer is a server with the guard on, Chrome's profile a real store
// whose folder the Security log audits, and the engine's rule and the
// programs' names stood in for.
func wvServer(t *testing.T) (*server, baits.Store, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "service.log")
	s := &server{log: logx.New(logPath, false), rec: recorder.New(), said: map[string]time.Time{}}
	s.recDirs = map[string]string{strings.ToLower(chromeData + `\Default`): chromeData + `\Default`}
	st := baits.Store{ID: "chrome-profile", Name: "your Chrome", Kind: baits.StoreBrowser, Root: chromeData, Files: []string{"*/Login Data"}}
	s.rec.SetStores([]baits.Store{st}, nil)
	s.eng = engine.New(s, 1)
	cfg := config.Default()
	cfg.SetRealDataLevel(config.RealDataStandard)
	s.eng.Configure(cfg, config.NewState())

	oldImg, oldLook, oldDOS := fastImage, ownWebViewLook, fastDOS
	fastImage = func(uint32) (string, error) { return wvImage, nil }
	ownWebViewLook = func(_ *engine.Engine, pid uint32) bool { return pid == ownWV }
	fastDOS = func(nt string) string {
		return strings.Replace(nt, `\Device\HarddiskVolume3`, `C:`, 1)
	}
	t.Cleanup(func() { fastImage, ownWebViewLook, fastDOS = oldImg, oldLook, oldDOS })
	return s, st, logPath
}

const loginNT = `\Device\HarddiskVolume3\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data`

// handed reports whether a read of the store by pid reached the guard
// (asking marks it heard).
func handed(s *server, pid uint32) bool { return !s.eng.RealFirst(pid, "chrome-profile") }

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, _ := os.ReadFile(path)
	return string(b)
}

// Check the identity of the WebView2 process and its parent before trusting a read.
func TestOwnWebView2sFastOpenIsNotARead(t *testing.T) {
	s, _, logPath := wvServer(t)
	s.fastHeard(fastOpen{at: time.Now(), nt: loginNT, pid: ownWV})
	if handed(s, ownWV) {
		t.Fatal("the own app's WebView2's open, heard by the fast watch, was handed on as a read")
	}
	if l := readLog(t, logPath); !strings.Contains(l, "the WebView2 of ABA's own app; counted only if the Security log reports a read") {
		t.Fatalf("no line about it: %q", l)
	}
}

// A read by the same process that the Security log reports is handed on
// as today (and judged as any program's: the engine's tests).
func TestOwnWebView2sReportedReadIsHandedOn(t *testing.T) {
	s, st, _ := wvServer(t)
	s.fastHeard(fastOpen{at: time.Now(), nt: loginNT, pid: ownWV})
	s.realRead(st, recorder.Open{At: time.Now(), Path: chromeData + `\Default\Login Data`, PID: ownWV, Image: wvImage})
	if !handed(s, ownWV) {
		t.Fatal("the Security log's read by the own app's WebView2 wasn't handed on")
	}
}

// Where the Security log can't report it, or for any other WebView2, the
// fast watch's open is handed on as today.
func TestFastOpenHandedOnWhereTheLogCantTell(t *testing.T) {
	for name, c := range map[string]struct {
		pid   uint32
		setup func(*server)
		via   string
	}{
		"Windows' Event Log stopped":  {ownWV, func(s *server) { s.logDown.set("a test", time.Now()) }, ""},
		"the folder not audited":      {ownWV, func(s *server) { s.recDirs = map[string]string{} }, ""},
		"through this PC's own share": {ownWV, nil, `\\localhost\C$`},
		"a WebView2 not the app's":    {otherWV, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, logPath := wvServer(t)
			if c.setup != nil {
				c.setup(s)
			}
			s.fastHeard(fastOpen{at: time.Now(), nt: loginNT, pid: c.pid, via: c.via})
			if !handed(s, c.pid) {
				t.Fatal("the fast watch's open wasn't handed on")
			}
			if strings.Contains(readLog(t, logPath), "the WebView2 of ABA's own app") {
				t.Fatal("said as the own app's WebView2")
			}
		})
	}
}

// With the guard off nothing is said (and nothing judged, as today).
func TestOwnWebView2WithTheGuardOff(t *testing.T) {
	s, st, logPath := wvServer(t)
	cfg := config.Default()
	cfg.SetRealDataLevel(config.RealDataOff)
	s.eng.Configure(cfg, config.NewState())
	if s.ownWebViewOpen(st, recorder.Open{At: time.Now(), Path: chromeData + `\Default\Login Data`, PID: ownWV, Image: wvImage}) {
		t.Fatal("taken with the guard off")
	}
	if strings.Contains(readLog(t, logPath), "the WebView2 of ABA's own app") {
		t.Fatal("said with the guard off")
	}
}

// A bait whose guard is down, opened by the own app's WebView2: judged as
// today (the bait path, never this rule).
func TestOwnWebView2AtACoveredBait(t *testing.T) {
	s, _, _ := wvServer(t)
	bait := chromeData + `\Default\Login Data`
	s.fast.covered = map[string][]string{strings.ToLower(bait): {`\Device\HarddiskVolume3\Users\bob\AppData\Local\Google\Chrome\User Data\Default`}}
	var got []fastOpen
	s.fast.onBait = func(_ string, o fastOpen) { got = append(got, o) }
	s.fastHeard(fastOpen{at: time.Now(), nt: loginNT, pid: ownWV})
	if len(got) != 1 {
		t.Fatalf("the bait read went to the bait path %d times", len(got))
	}
}
