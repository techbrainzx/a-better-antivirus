package service

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

func TestSettingsAtUpdateHandover(t *testing.T) {
	stable := &update.Release{Tag: "v1.2.3"}
	beta := &update.Release{Tag: "v1.2.3-beta.1"}
	on := &config.Config{AutoUpdate: true}
	if !autoUpdateAllowed(on, stable) || autoUpdateAllowed(on, beta) || autoUpdateAllowed(nil, stable) || autoUpdateAllowed(on, nil) {
		t.Fatal("default channel must accept stable releases only with a readable configuration")
	}
	on.UpdateChannel = "beta"
	if !autoUpdateAllowed(on, stable) || !autoUpdateAllowed(on, beta) {
		t.Fatal("beta subscriber lost an eligible release")
	}
	on.UpdateChannel = "stable"
	if autoUpdateAllowed(on, beta) {
		t.Fatal("beta installation remained enabled after opt-out")
	}
	on.AutoUpdate = false
	if autoUpdateAllowed(on, stable) {
		t.Fatal("automatic installation remained enabled after opt-out")
	}
}
