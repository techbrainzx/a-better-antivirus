package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The record of who started what, kept across a restart of the service
// (an update stops it too): see netrec's keep.go for what is kept and what
// is believed. It's written every minute (when it changed) and as the
// service stops, into ABA's data folder, which only the system can write
// to (Windows: SYSTEM and Administrators; macOS and Linux: root, the file
// 0600): a program running as you can't give itself a nicer ancestry.
// Missing, damaged, edited by hand, from before the computer last started:
// it's set aside as a whole, and what runs counts as "not seen starting",
// as it did before it was kept.

func lineageFile() string { return filepath.Join(paths.DataDir(), "lineage.json") }

// lineageLoad reads what the last run kept, for the record to take back
// when it begins: from the service's start, before the record starts.
func (s *server) lineageLoad() {
	b, err := os.ReadFile(lineageFile())
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.log.Printf("who started what before the service stopped: can't read it (%v)", err)
		return
	}
	k, err := netrec.DecodeKept(b, bootMark())
	if err != nil {
		s.log.Printf("who started what before the service stopped: set aside, %v", err)
		return
	}
	s.kept = &k
	if rec := s.keptRecord(); rec != nil {
		rec.RestoreAtBegin(k)
	}
	s.log.Printf("who started what before the service stopped: %d processes to take back", len(k.Procs))
}

// lineageSave writes the record down, if it changed since it last was.
func (s *server) lineageSave() {
	rec := s.keptRecord()
	boot := bootMark()
	if rec == nil || boot == "" {
		return
	}
	k, ok := rec.Keep(boot)
	if !ok {
		return
	}
	what, _ := json.Marshal(k.Procs)
	sum := sha256.Sum256(what)
	s.keptMu.Lock()
	defer s.keptMu.Unlock()
	if bytes.Equal(sum[:], s.keptSum[:]) {
		return
	}
	b, err := netrec.EncodeKept(k)
	if err == nil {
		err = writeOwnFile(lineageFile(), b)
	}
	if err != nil {
		s.log.Printf("who started what: can't write it down (%v)", err)
		return
	}
	s.keptSum = sum
}

// writeOwnFile writes b to path through a file beside it, renamed over it
// once on disk: never half written. Made 0600 (macOS, Linux); on Windows
// the data folder's own permissions.
func writeOwnFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, 0o600)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
