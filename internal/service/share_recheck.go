package service

import (
	"errors"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
)

// A successful server close never proves that a client can no longer read.
// The server can report the same handle, a new open, or no current open.
// Only the watcher successfully rearming the bait establishes protection.
type shareCheck struct {
	closed, stillOpen, newOpen int
	verified                   bool
	err                        error
}

func (r shareCheck) clear() bool { return r.verified && r.stillOpen == 0 && r.newOpen == 0 }

// recheckShare binds each proposed close to a fresh server listing. Never
// follow an ID to a different file or account. Leave new opens for a fresh
// attribution pass, including the normal alert for a different reader.
func recheckShare(path string, hs []loopback.Holder, list func(string) ([]loopback.ServerOpen, error), closeOpen func(uint32) error, same func(string, string) bool) shareCheck {
	var r shareCheck
	want := map[uint32]string{}
	for _, h := range hs {
		want[h.ID] = h.User
	}
	match := func(o loopback.ServerOpen) bool {
		user, ok := want[o.ID]
		return ok && o.Path != "" && same(path, o.Path) && strings.EqualFold(user, o.User)
	}
	before, err := list(path)
	if err != nil {
		r.err = err
		return r
	}
	seen := map[uint32]bool{}
	for _, o := range before {
		if !match(o) || seen[o.ID] {
			continue
		}
		seen[o.ID] = true
		if err := closeOpen(o.ID); err != nil {
			r.err = errors.Join(r.err, err)
			continue
		}
		r.closed++
	}
	after, err := list(path)
	if err != nil {
		r.err = errors.Join(r.err, err)
		return r
	}
	r.verified = true
	for _, o := range after {
		if o.Path == "" || !same(path, o.Path) {
			continue
		}
		if match(o) {
			r.stillOpen++
		} else {
			r.newOpen++
		}
	}
	return r
}
