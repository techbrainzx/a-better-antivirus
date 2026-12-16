package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os/exec"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

// updateLoop checks for a new signed release a few minutes after start, then
// about once a day, when the user turned automatic updates on.
func (s *server) updateLoop(ctx context.Context) {
	// The desktop app of this version, on a PC that doesn't have it yet
	// (updated by a version from before the app): whether or not automatic
	// updates are on.
	go s.safe("desktop app", func() {
		update.KeepApp(ctx, Version, s.log.Printf, nil)
	})
	// Decoys planted with older fake content: planted again, once per
	// version (refresh.go).
	go s.safe("decoys refresh", s.refreshDecoysStart)
	updateSchedule(ctx, func() { s.safe("update check", func() { s.checkForUpdate(ctx) }) })
}

func updateSchedule(ctx context.Context, check func()) {
	scheduled(ctx, 5*time.Minute+rand.N(15*time.Minute), func() time.Duration {
		check()
		return 24*time.Hour + rand.N(2*time.Hour)
	})
}

// dropLearningMode saves, once, a config file that still has learning
// mode's end date (learning mode was removed): loading it worked out whether
// the Strict check is owed (config.StrictCheckOwed), and that's kept from
// now on, however long it takes the person to open the app.
func (s *server) dropLearningMode() {
	s.mu.Lock()
	from := s.cfg != nil && s.cfg.FromLearningMode()
	s.mu.Unlock()
	if !from {
		return
	}
	cfg, err := config.LoadConfig()
	if err != nil || !cfg.FromLearningMode() {
		return
	}
	if err := config.SaveConfig(cfg); err != nil {
		s.log.Printf("learning mode's date: %v", err)
		return
	}
	s.log.Printf("learning mode's date dropped from the settings (Strict check owed: %v)", cfg.StrictCheckOwed)
}

func recordUpdate(latest, result string, installFailed bool) {
	config.UpdateState(func(st *config.State) error {
		st.RecordUpdateCheck(latest, result, time.Now())
		if installFailed {
			st.RecordUpdateFailure(st.Update.LastCheck)
		}
		return nil
	})
}

func (s *server) checkForUpdate(ctx context.Context) {
	s.mu.Lock()
	on := s.cfg != nil && s.cfg.AutoUpdate
	channel := update.Stable
	if s.cfg != nil {
		channel = update.Channel(s.cfg.UpdateChannel)
	}
	s.mu.Unlock()
	if !on || !update.Updatable(Version) {
		return
	}
	// Never touch the install while something is frozen or the PC is isolated:
	// a restart in the middle of an incident is the last thing you want.
	if st, err := config.LoadState(); err == nil && (st.Isolation != nil || len(st.Frozen) > 0) {
		s.log.Printf("update check skipped: an incident is in progress")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	rel, err := update.Find(ctx, channel)
	if err != nil {
		s.log.Printf("update check (%s): %v", channel, err)
		recordUpdate("", "check failed: "+err.Error(), false)
		return
	}
	if !update.Newer(Version, rel.Tag) {
		recordUpdate(rel.Tag, "up to date", false)
		return
	}
	s.log.Printf("update: %s is available on %s (running %s); downloading", rel.Tag, channel, Version)
	exe, err := update.Download(ctx, rel, update.Dir(), channel)
	if err != nil {
		s.log.Printf("update: %v", err)
		recordUpdate(rel.Tag, "not installed: "+withAVHint(err), true)
		return
	}
	// A download can take minutes. Respect changes made in Settings
	// before handing it to the installer, including opting out of betas.
	cfg, err := config.LoadConfig()
	if err != nil || !autoUpdateAllowed(cfg, rel) {
		s.log.Printf("update: deferred %s because automatic updates or the channel could not be confirmed", rel.Tag)
		return
	}
	update.Cleanup(exe)
	s.log.Printf("update: %s verified (signature + checksum); handing over to it", rel.Tag)
	recordUpdate(rel.Tag, "installing "+rel.Tag, false)

	// The new binary stops this service, swaps the files and starts itself.
	// It must outlive us, so it runs detached.
	cmd := exec.Command(exe, "update", "apply", "--file", exe, "--from", Version)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		// Downloaded and checked a moment ago: gone, or refused, is an
		// antivirus' doing (Windows says so: ERROR_VIRUS_INFECTED).
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w (%w)", err, install.ErrAVBlocked)
		}
		s.log.Printf("update: could not start the installer: %v", err)
		recordUpdate(rel.Tag, "not installed: "+withAVHint(err), true)
		return
	}
	// The hand-over: the verified new version is ABA from here on (by its
	// process, engine's own.go), until it stops this service. What it does
	// before that is recognised by this and nothing else.
	s.registerOwn(cmd.Process)
	cmd.Process.Release()
}

func autoUpdateAllowed(cfg *config.Config, r *update.Release) bool {
	return cfg != nil && cfg.AutoUpdate && r != nil && update.Allowed(cfg.UpdateChannel, r) == nil
}

// withAVHint is err's words, and what to do when an antivirus is what
// stopped the update (install.AVBlocked): the app shows them.
func withAVHint(err error) string {
	if install.AVBlocked(err) {
		return err.Error() + ". " + install.AVHint()
	}
	return err.Error()
}
