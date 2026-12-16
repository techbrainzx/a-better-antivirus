//go:build !windows

package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// fileBorn is when the file at path arrived, read the way the classifier
// reads it (classify.Arrived: its birth time, on Linux when its details
// last changed where there is none; zero if it can't be read). For the
// administrator's-tool rule (admins.go): before, macOS and Linux had no
// reader here and every program's age was "not known".
func fileBorn(path string) time.Time { return classify.Arrived(path) }
