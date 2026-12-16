package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
	"golang.org/x/sys/windows"
)

// iconLoop starts ABA's icon and window in the sessions people sign in to
// (see tray.go), until ctx is done.
func (s *server) iconLoop(ctx context.Context) {
	k := newIconKeeper()
	k.owed = s.updatedTo
	k.logf = s.log.Printf
	k.adopt = func(sess uint32) iconRun {
		if r := runningIcon(sess, paths.InstalledApp()); r != nil {
			return r
		}
		return nil
	}
	pollNow(ctx, iconEvery, func() {
		s.safe("tray", func() { s.iconTick(k, time.Now()) })
	})
}

func (s *server) iconTick(k *iconKeeper, now time.Time) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	app := paths.InstalledApp()
	fi, err := os.Stat(app)
	if err != nil || !fi.Mode().IsRegular() {
		return // the desktop executable is not installed
	}
	if k.restartOwed(fi) {
		// An update: the icons that run the old app go, and start again
		// from the new one on the next look (they've gone by then).
		install.QuitIcons()
		if n := install.EndOldIcons(); n > 0 {
			s.log.Printf("tray: ended %d icon(s) still running the app from before the update", n)
		}
		k.restartIcons()
		s.log.Printf("%s", iconUpdatedLine(cfg.IconOn()))
		return
	}
	ins, err := session.SignIns()
	if err != nil {
		if s.once("tray sessions", time.Hour) {
			s.log.Printf("tray: listing the sessions: %v", err)
		}
		return
	}
	logons := map[uint32]time.Time{}
	for _, in := range ins {
		logons[in.Session] = in.At
	}
	starts := k.plan(logons, cfg.IconOn(), cfg.OpenAtStartup, now)
	for _, st := range starts {
		if st.icon {
			// The icon goes away when the status anyone may read says it's
			// off. Just switched back on, that file may still say off (it's
			// written after the settings are read again): the VM showed a
			// new icon reading it and going at once. Written now, it agrees.
			s.publish()
			break
		}
	}
	for _, st := range starts {
		var iconErr, windowErr error
		if st.icon {
			// As the person, without administrator rights: it only reads
			// what anyone may read, and opens the app the usual way.
			var run *session.IconRun
			if run, iconErr = session.LaunchIconIn(st.logon.session, app); iconErr == nil {
				k.started(st.logon, run, now)
				s.log.Printf("tray: ABA's icon started in session %d", st.logon.session)
			}
		}
		if st.window {
			// The usual way: the app asks Windows for administrator rights
			// (declined: its locked view).
			if windowErr = session.LaunchWithInputIn(st.logon.session, app, nil, "--elevate"); windowErr == nil {
				s.log.Printf("tray: ABA's window opened in session %d as they signed in", st.logon.session)
			}
		}
		if iconErr != nil || windowErr != nil {
			k.failed(st.logon, iconErr != nil, windowErr != nil)
			if s.once("tray start", 10*time.Minute) {
				s.log.Printf("tray: starting in session %d: icon %v, window %v", st.logon.session, iconErr, windowErr)
			}
		}
	}
}

// runningIcon finds ABA's icon (app --tray) running in a session, and keeps
// hold of it so the service can tell when it ends (nil: none there).
func runningIcon(sess uint32, app string) *handleRun {
	snap, err := procinfo.Snapshot()
	if err != nil {
		return nil
	}
	for pid := range snap {
		var in uint32
		if windows.ProcessIdToSessionId(pid, &in) != nil || in != sess {
			continue
		}
		img, err := procinfo.ImagePath(pid)
		if err != nil || !strings.EqualFold(filepath.Clean(img), filepath.Clean(app)) {
			continue
		}
		if cl, err := procinfo.CommandLine(pid); err != nil || !strings.Contains(cl, " --tray") {
			continue
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			continue
		}
		return &handleRun{h: h}
	}
	return nil
}

// handleRun is an icon the service didn't start but watches (runningIcon).
type handleRun struct{ h windows.Handle }

func (r *handleRun) Ended() (bool, int) {
	if r.h == 0 {
		return true, -1
	}
	if ev, err := windows.WaitForSingleObject(r.h, 0); err != nil || ev != windows.WAIT_OBJECT_0 {
		return false, 0
	}
	var code uint32
	if windows.GetExitCodeProcess(r.h, &code) != nil {
		return true, -1
	}
	return true, int(int32(code))
}

func (r *handleRun) Close() {
	if r.h != 0 {
		windows.CloseHandle(r.h)
		r.h = 0
	}
}
