package cli

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

// `aba update --check` without admin rights can't read the config: the
// channel comes from the status file, and without one it says so instead
// of checking releases only on a beta PC.
func TestUpdateChannelWithoutAdmin(t *testing.T) {
	denied := func() (*config.Config, error) { return nil, fs.ErrPermission }
	pub := func(ch string) func() (*config.Public, error) {
		return func() (*config.Public, error) { return &config.Public{UpdateChannel: ch}, nil }
	}
	noPub := func() (*config.Public, error) { return nil, fs.ErrPermission }
	cfg := func(ch string) func() (*config.Config, error) {
		return func() (*config.Config, error) { return &config.Config{UpdateChannel: ch}, nil }
	}
	cases := []struct {
		name    string
		cfg     func() (*config.Config, error)
		pub     func() (*config.Public, error)
		want    string
		wantErr bool
	}{
		{"admin, beta", cfg("beta"), noPub, update.Beta, false},
		{"admin, stable", cfg(""), pub("beta"), update.Stable, false},
		{"not set up", func() (*config.Config, error) { return nil, config.ErrNotInstalled }, noPub, update.Stable, false},
		{"not admin, status says beta", denied, pub("beta"), update.Beta, false},
		{"not admin, status says stable", denied, pub("stable"), update.Stable, false},
		{"not admin, old service's status", denied, pub(""), "", true},
		{"not admin, no status", denied, noPub, "", true},
	}
	for _, c := range cases {
		got, err := channelFrom(c.cfg, c.pub)
		if c.wantErr {
			if err == nil || !strings.Contains(err.Error(), "run it as administrator") {
				t.Errorf("%s: %q %v, want an error", c.name, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
}
