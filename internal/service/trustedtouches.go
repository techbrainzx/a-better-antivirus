package service

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
)

// startTrusted opens the short record of bait touches by programs ABA
// trusts outright (package trusted) and has the engine note them into it:
// in memory, written out with the counts every minute (main loop) and as
// the service stops. Before the watchers start. In every build: `aba alerts
// --all` lists them.
func (s *server) startTrusted() {
	s.trusted = trusted.Open(trusted.File(), time.Now(), s.log.Printf)
	s.eng.Trusted = s.trusted.Note
}
