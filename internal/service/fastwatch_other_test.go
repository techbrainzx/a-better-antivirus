//go:build !windows

package service

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// macOS and Linux have no fast watch: on by default changes nothing there,
// and Upkeep has no line about it.
func TestFastSwitchDoesNothingHere(t *testing.T) {
	s := &server{}
	l := &fastLog{}
	s.fast.hand, s.fast.logf = func(fastOpen) {}, l.logf // (set: fastReadSync keeps them)
	cfg := &config.Config{}
	st := baits.Store{ID: "chrome-profile", Kind: baits.StoreBrowser, Name: "Chrome"}
	s.fastReadSync(cfg, []baits.Store{st})
	if s.fast.on() || len(l.lines) != 0 {
		t.Fatalf("on: %v, said %q", s.fast.on(), l.lines)
	}
	s.fastHealth(cfg, func(name string, ok bool, detail string, lasting ...string) {
		t.Errorf("an Upkeep line here: %s: %s", name, detail)
	})
}
