package engine

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
)

// ImageOf is the disk image file mounted at mount (origin.Imager), from
// `hdiutil info`: what's inside a mounted image has no download stamp, the
// image file in Downloads has Safari's. Bounded by the look's deadline (at
// most 3 s).
func (l *looker) ImageOf(mount string) string {
	if !strings.HasPrefix(mount, "/Volumes/") {
		return ""
	}
	wait := time.Until(l.until)
	if wait <= 0 {
		return ""
	}
	if wait > 3*time.Second {
		wait = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "info").Output()
	if err != nil {
		return ""
	}
	return origin.ImageFromHdiutil(string(out), mount)
}

var _ origin.Imager = (*looker)(nil)
