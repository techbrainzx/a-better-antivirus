package service

// ABA's record of what it saw run (package firstseen): the floor under a
// program's own file times for the rules that are gentle with a program
// for having been where it is a while (classify's floor.go).

import (
	"context"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/firstseen"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// firstSeenFile is the record, in ABA's data folder.
func firstSeenFile() string { return filepath.Join(paths.DataDir(), "first-seen.json") }

// firstSeenStart reads the record, hands it to the rules, and keeps it
// from the record of process starts until ctx ends (written when it does).
func (s *server) firstSeenStart(ctx context.Context) {
	st := firstseen.Open(firstSeenFile())
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	st.SignerOf = func(p string) string {
		if cls.SystemBinary(p) {
			return "" // (the system's own: no rule asks its age)
		}
		if sig := s.verifyFile(p); sig.Valid {
			return sig.Signer
		}
		return ""
	}
	classify.SetFloor(st)
	go s.safe("first seen", func() { s.firstSeenLoop(ctx, st) })
}

func firstSeenTickers() (scan, save *time.Ticker) {
	return time.NewTicker(time.Minute), time.NewTicker(10 * time.Minute)
}

// firstSeenLoop notes, once a minute, each program the start record heard
// start (never in the record's own path: a look at the file each, at most
// once in ten minutes per program), and writes the record every ten
// minutes when something changed.
func (s *server) firstSeenLoop(ctx context.Context, st *firstseen.Store) {
	tick, save := firstSeenTickers()
	defer tick.Stop()
	defer save.Stop()
	defer func() {
		if err := st.Save(); err != nil {
			s.log.Printf("first-seen record: %v", err)
		}
	}()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-save.C:
			if err := st.Save(); err != nil {
				s.log.Printf("first-seen record: %v", err)
			}
			continue
		case <-tick.C:
		}
		rec := s.startRecord()
		if rec == nil {
			continue
		}
		done := map[string]bool{}
		for _, b := range rec.StartedSince(last) {
			if b.Start.After(last) {
				last = b.Start
			}
			if b.Image != "" && !done[b.Image] {
				done[b.Image] = true
				st.Ran(b.Image)
			}
		}
	}
}
