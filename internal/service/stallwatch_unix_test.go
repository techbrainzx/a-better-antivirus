//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The outside watch is off unless asked for; switched on it's started
// (and protected from freezes), switched off it's ended, and once the
// service is stopping it's ended and never started again. (A shell script
// stands in for `aba stall-watch`: it reads its input until it closes.)
func TestStallWatchOnOff(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "aba")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat >/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv(stallWatchEnv)
	s := &server{log: logx.New(filepath.Join(dir, "service.log"), false), cliExe: fake, cfg: &config.Config{}}
	alive := func(pid int) bool { return syscall.Kill(pid, 0) == nil }

	s.stallWatchTick()
	if s.stallWatch.cmd != nil {
		t.Fatal("the watch started though it's off")
	}
	s.mu.Lock()
	s.cfg.StallWatch = true
	s.mu.Unlock()
	s.stallWatchTick()
	c := s.stallWatch.cmd
	if c == nil {
		t.Fatal("the watch didn't start when switched on")
	}
	pid := c.Process.Pid
	if !procinfo.Protected(uint32(pid)) {
		t.Fatal("the running watch isn't protected from freezes")
	}
	s.stallWatchTick() // a heartbeat
	s.mu.Lock()
	s.cfg.StallWatch = false
	s.mu.Unlock()
	s.stallWatchTick()
	if s.stallWatch.cmd != nil {
		t.Fatal("still on after switched off")
	}
	time.Sleep(100 * time.Millisecond)
	if alive(pid) {
		t.Fatal("the watch process is still running after switched off")
	}

	s.mu.Lock()
	s.cfg.StallWatch = true
	s.mu.Unlock()
	s.stallWatchTick()
	if s.stallWatch.cmd == nil {
		t.Fatal("didn't start again when switched on again")
	}
	pid = s.stallWatch.cmd.Process.Pid
	s.endStallWatch()
	time.Sleep(100 * time.Millisecond)
	if alive(pid) {
		t.Fatal("the watch outlived the service's stop")
	}
	s.stallWatchTick()
	if s.stallWatch.cmd != nil {
		t.Fatal("started again while the service is stopping")
	}
	if procinfo.Protected(uint32(pid)) {
		t.Fatal("an ended watch's pid is still protected")
	}
}
