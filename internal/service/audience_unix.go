//go:build darwin || linux

package service

import (
	"errors"
	"strconv"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"

	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

func privatePopups(only *uint32, exe string, choose func(string, bool) []byte) ([]*session.Popup, error) {
	people, err := session.AppPeople()
	if err != nil {
		return nil, err
	}
	var out []*session.Popup
	for _, person := range people {
		if only != nil && *only != person.UID {
			continue
		}
		data := choose(strconv.FormatUint(uint64(person.UID), 10), person.Admin && person.Verified)
		if data == nil {
			continue
		}
		p, e := session.LaunchPopupIn(person.UID, exe, data, "notify")
		if p != nil {
			out = append(out, p)
		}
		err = errors.Join(err, e)
	}
	return out, err
}

func (s *server) deliver(a *alerts.Alert, b []byte) { s.showPopup(a, b) }
