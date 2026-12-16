//go:build darwin || linux

package service

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// startRecordToClassify hands the classifier what the start record says
// started a process, for a process the system took over from a starter
// that has exited (see classify.SetStartRecord).
func (s *server) startRecordToClassify() {
	classify.SetStartRecord(s.recordedStarters)
}

// recordedStarters is what started pid (created at createTime, as
// procinfo gives it), parent first, as the start record saw it: one still
// running with its create time (only where its live start matches the
// record's: a PID used again since is someone else), the others marked as
// exited, with when they started (procinfo's create time: what tells a
// starter's start time to the alert about it, never to look it up by PID).
func (s *server) recordedStarters(pid uint32, createTime int64) []procinfo.Ancestor {
	rec := s.startRecord()
	if rec == nil || createTime <= 0 {
		return nil
	}
	start, ok := startOnRecord(createTime)
	if !ok {
		return nil
	}
	var out []procinfo.Ancestor
	for _, f := range rec.Lineage(pid, start, 8) {
		a := procinfo.Ancestor{PID: f.PID, Image: f.Image, Exited: true, CreateTime: createOnRecord(f.Start), CmdLine: f.CmdLine, Unseen: f.Unseen, Comm: f.Comm}
		if f.Exit.IsZero() {
			if ct, err := procinfo.CreateTime(f.PID); err == nil {
				if live, ok := startOnRecord(ct); ok && durAbs(live.Sub(f.Start)) < time.Second {
					a.CreateTime, a.Exited = ct, false
				}
			}
		}
		out = append(out, a)
	}
	return out
}

// unixLineage is Ops.Lineage on macOS and Linux: the start record's
// (recordedStarters).
func (s *server) unixLineage(pid uint32, createTime int64) []procinfo.Ancestor {
	return s.recordedStarters(pid, createTime)
}

// unixStartOf is Ops.StartOf on macOS and Linux: the process pid that was
// running at at (the time of day), as the start record saw it start.
func (s *server) unixStartOf(pid uint32, at time.Time) (int64, string) {
	rec := s.startRecord()
	if rec == nil || pid == 0 {
		return 0, ""
	}
	start, image, ok := rec.StartOf(pid, wallOnRecord(at))
	if !ok {
		return 0, ""
	}
	ct := createTimeOnRecord(start)
	if ct == 0 {
		return 0, ""
	}
	return ct, image
}
