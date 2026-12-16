package service

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// RunningCode says who made the code pid runs, image being its name: the
// kernel's own account of the running code, not only the file now at that
// name (see classify.RunningSig). file checks the file at image.
func (s *server) RunningCode(pid uint32, image string, file func() provenance.Result) provenance.Result {
	return classify.RunningSig(pid, image, file)
}
