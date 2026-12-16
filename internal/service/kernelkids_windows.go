package service

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// KernelOffspring is what the process pid (created at createTime) made,
// and what those made, as the kernel's own process starts say (see
// engine.KernelStarts): each running one by its exact creation time.
func (s *server) KernelOffspring(pid uint32, createTime int64) ([]engine.Offspring, bool) {
	rec := s.startRecord()
	if rec == nil || !rec.Kernel().On() {
		return nil, false
	}
	created, ok := startOnRecord(createTime)
	if !ok {
		return nil, true
	}
	return kernelOffspring(rec.Kernel(), pid, created, procinfo.LiveCreateTime), true
}
