//go:build !windows

package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

func hasTTY(pid uint32) bool { return procinfo.TTY(pid) != 0 }
