//go:build linux || darwin

package service

import (
	"context"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// iconLoop starts ABA's icon (the menu bar on macOS, the desktop's panel on
// Linux) for each person who logs in at the screen, and, when asked for,
// ABA's window (see tray.go), until ctx is done. As on Windows there's no
// autostart entry: the service is what starts them.
func (s *server) iconLoop(ctx context.Context) {
	k := newIconKeeper()
	k.owed = s.updatedTo
	k.logf = s.log.Printf
	k.adopt = adoptIcon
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
		// An update: each icon sees its app's file change and becomes the
		// new one by itself; those that were ended with the old app start
		// again on the next look (a second copy goes at once: one each).
		k.restartIcons()
		s.log.Printf("%s", iconUpdatedLine(cfg.IconOn()))
		return
	}
	if !cfg.IconOn() && !cfg.OpenAtStartup {
		k.plan(nil, false, false, now) // (forget who was seen)
		return
	}
	logons, err := session.DesktopLogins()
	if err != nil {
		if s.once("tray sessions", time.Hour) {
			s.log.Printf("tray: listing the logins: %v", err)
		}
		return
	}
	starts := k.plan(logons, cfg.IconOn(), cfg.OpenAtStartup, now)
	for _, st := range starts {
		if st.icon {
			// The icon goes when the status anyone may read says it's off:
			// written now, it agrees with the settings (see tray_windows.go).
			s.publish()
			break
		}
	}
	for _, st := range starts {
		uid := st.logon.session
		p, err := session.IconPerson(uid)
		if err != nil {
			k.failed(st.logon, st.icon, st.window)
			continue
		}
		var iconErr, windowErr error
		if st.icon {
			var run *session.IconRun
			if run, iconErr = session.LaunchIcon(p, app); iconErr == nil {
				k.started(st.logon, run, now)
				s.log.Printf("tray: ABA's icon started for uid %d", uid)
			}
		}
		if st.window {
			// The usual way: the app asks for an administrator's password
			// (declined: its locked view).
			var l *session.AppLaunch
			if l, windowErr = session.LaunchAppFor(p, app, nil, "--elevate"); windowErr == nil {
				l.Close()
				s.log.Printf("tray: ABA's window opened for uid %d as they logged in", uid)
			}
		}
		if iconErr != nil || windowErr != nil {
			k.failed(st.logon, iconErr != nil, windowErr != nil)
			if s.once("tray start", 10*time.Minute) {
				s.log.Printf("tray: starting for uid %d: icon %v, window %v", uid, iconErr, windowErr)
			}
		}
	}
}
