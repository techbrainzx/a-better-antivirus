package service

import "time"

// SentHosts is where the process pid (started at createTime), and what it
// started, connected since it started, as ABA's network record saw it: the
// name each address was looked up by, else the address. known is false
// when the record can't say for sure (not running, behind, a gap, or
// forgotten): then nothing is claimed either way. For a backup you said was
// yours (the engine's backup.go): a run that connects somewhere the run you
// allowed didn't is a new alert.
func (s *server) SentHosts(pid uint32, createTime int64) (hosts []string, known bool) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if s.netRec == nil || !s.netRec.Running() || cfg == nil || cfg.NoRecorder {
		return nil, false
	}
	start, ok := startOnRecord(createTime)
	if !ok {
		return nil, false
	}
	return s.netRec.BackupHosts(pid, start, time.Now())
}
