package service

import (
	"errors"
	"testing"
	"testing/synctest"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A version upgrade replaces files after the startup check. Reload arms
// the new files, but their checks must come from the service's main loop.
func TestDecoysRefreshRequestsFreshCheck(t *testing.T) {
	original := decoysRefresh
	t.Cleanup(func() { decoysRefresh = original })
	replaced := []string{"desktop-passwords", "brave", "metamask"}
	for _, tc := range []struct {
		name string
		ids  []string
		err  error
		want int
	}{
		{"replanted", replaced, nil, 1},
		{"unchanged", nil, nil, 0},
		{"reload failed", replaced, errors.New("reload failed"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &server{healthSoon: make(chan struct{}, 1), letGo: func() []uint32 { return nil }}
				decoysRefresh = func(*server, *config.Config) ([]string, []string, error) {
					return tc.ids, nil, tc.err
				}
				if _, _, err := s.refreshDecoys(&config.Config{}); err != tc.err {
					t.Fatal(err)
				}
				synctest.Wait()
				if got := len(s.healthSoon); got != tc.want {
					t.Fatalf("got %d immediate health checks, want %d", got, tc.want)
				}
			})
		})
	}
}
