package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ffWalletEvery: how often the prefs.js of the Firefox-family profiles are
// looked at (sizes and times only) for a wallet add-on installed or
// removed, or a new profile, since the real stores were last worked out.
const ffWalletEvery = 30 * time.Second

// watchFirefoxWallets works the real stores out again (syncRecorder) when
// a Firefox-family profile's prefs.js changed: that's where Firefox notes a
// newly installed add-on's folder (baits: firefoxwallets.go). Without it a
// wallet installed after the start would be guarded from the next health
// check on, up to 5 minutes later.
func (s *server) watchFirefoxWallets(done <-chan struct{}) {
	watchPrefs(done, s.firefoxPrefsStamp, func() {
		if st, err := config.LoadState(); err == nil {
			s.syncRecorder(st)
		}
	})
}

func watchPrefs(done <-chan struct{}, current func() string, refresh func()) {
	t := time.NewTicker(ffWalletEvery)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		stamp := current()
		if stamp != last && last != "" {
			refresh()
		}
		last = stamp
	}
}

// firefoxPrefsStamp is how the prefs.js of the real stores' Firefox-family
// profiles are now ("" when no store is watched).
func (s *server) firefoxPrefsStamp() string {
	if s.rec == nil {
		return ""
	}
	return baits.FirefoxPrefsStamp(s.rec.Stores())
}

// ffFoundFile keeps what the Firefox wallet guard found (wallet folders in
// profiles, profiles kept outside their browser's folder) across a restart
// of ABA, so that a line taken out of a profile's prefs.js while ABA was
// off doesn't take its wallet's guard away either (baits: ffFound). In
// ABA's own data folder, which only administrators can change; written
// 0600. Missing or damaged: nothing is taken back, and what's found from
// then on is kept again.
func ffFoundFile() string { return filepath.Join(paths.DataDir(), "firefox-found.json") }

// ffFoundMax: a bigger file than this isn't ABA's.
const ffFoundMax = 1 << 20

func ffFoundLoad() { ffFoundLoadFrom(ffFoundFile()) }

func ffFoundLoadFrom(file string) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > ffFoundMax {
		return
	}
	var found baits.FirefoxFound
	if json.NewDecoder(f).Decode(&found) == nil {
		baits.KeepFirefoxFound(found)
	}
}

// ffFoundSave writes what's found when it changed.
func ffFoundSave(logf func(string, ...any)) { ffFoundSaveTo(ffFoundFile(), logf) }

func ffFoundSaveTo(file string, logf func(string, ...any)) {
	found, changed := baits.TakeFirefoxFound()
	if !changed {
		return
	}
	if err := ffFoundWrite(file, found); err != nil {
		logf("firefox wallets: couldn't keep what was found: %v", err)
	}
}

func ffFoundWrite(file string, found baits.FirefoxFound) error {
	b, err := json.Marshal(found)
	if err != nil {
		return err
	}
	return config.WriteDataFile(file, b)
}
