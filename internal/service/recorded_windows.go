//go:build windows

package service

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// (Windows keeps its record in the network record: see Lineage, StartOf.)
func (s *server) unixLineage(uint32, int64) []procinfo.Ancestor { return nil }
func (s *server) unixStartOf(uint32, time.Time) (int64, string) { return 0, "" }
