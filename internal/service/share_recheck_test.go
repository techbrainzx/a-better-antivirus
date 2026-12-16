package service

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
)

func TestShareCloseVerification(t *testing.T) {
	file := loopback.ServerOpen{ID: 17, Path: "bait", User: "sam"}
	other := loopback.ServerOpen{ID: 17, Path: "another", User: "sam"}
	reused := loopback.ServerOpen{ID: 17, Path: "bait", User: "someone else"}
	next := loopback.ServerOpen{ID: 19, Path: "bait", User: "sam"}
	h := []loopback.Holder{{ID: file.ID, User: file.User}}
	for _, c := range []struct {
		name          string
		before, after []loopback.ServerOpen
		fail          int
		want          []uint32
		clear         bool
		same, new     int
	}{
		{"gone", []loopback.ServerOpen{file}, []loopback.ServerOpen{other}, 0, []uint32{17}, true, 0, 0},
		{"still listed", []loopback.ServerOpen{file}, []loopback.ServerOpen{file}, 0, []uint32{17}, false, 1, 0},
		{"reopened", []loopback.ServerOpen{file}, []loopback.ServerOpen{next}, 0, []uint32{17}, false, 0, 1},
		{"reused for a different path", []loopback.ServerOpen{other}, nil, 0, nil, true, 0, 0},
		{"different account", []loopback.ServerOpen{reused}, []loopback.ServerOpen{reused}, 0, nil, false, 0, 1},
		{"failed before", nil, nil, 1, nil, false, 0, 0},
		{"failed after", []loopback.ServerOpen{file}, nil, 2, []uint32{17}, false, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var closed []uint32
			n := 0
			got := recheckShare(file.Path, h, func(string) ([]loopback.ServerOpen, error) {
				n++
				if n == c.fail {
					return nil, errors.New("no listing")
				}
				if n == 1 {
					return c.before, nil
				}
				return c.after, nil
			}, func(id uint32) error { closed = append(closed, id); return nil }, strings.EqualFold)
			if !slices.Equal(closed, c.want) || got.clear() != c.clear || got.newOpen != c.new || got.stillOpen != c.same || (got.err != nil) != (c.fail > 0) {
				t.Fatalf("closed=%v state=%+v", closed, got)
			}
		})
	}
}
