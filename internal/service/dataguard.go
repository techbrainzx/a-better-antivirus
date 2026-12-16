package service

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/dataguard"
)

// guardData closes ABA's data folder again when it's found open to others
// (package dataguard): at start, and at a health check that finds it open
// (the look is cheap; the repair walks the folder only then). A change to
// the settings made meanwhile without ABA is kept for the app to show.
func (s *server) guardData(startup bool) {
	if !startup {
		if err := dataguard.Check(); err == nil {
			return
		} else {
			s.log.Printf("data folder open to others: %v", err)
		}
	}
	rep, err := dataguard.Heal()
	if err != nil {
		s.log.Printf("closing the data folder again: %v", err)
	}
	if f := rep.Folder; f.Changed() {
		s.log.Printf("data folder closed again: %d checked, %d were open, %d owned by others, %d links taken out", f.Checked, len(f.Opened), len(f.Foreign), len(f.Removed))
	}
	if rep.Change != nil && !rep.Change.Empty() {
		s.log.Printf("settings changed without ABA: %d trusted added, %d removed, other: %v", len(rep.Change.TrustedAdded), len(rep.Change.TrustedRemoved), rep.Change.Other)
	}
}
