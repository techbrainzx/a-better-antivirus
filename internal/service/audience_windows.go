package service

import (
	"errors"

	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

func privatePopups(only *uint32, exe string, choose func(string, bool) []byte) ([]*session.Popup, error) {
	ids, err := session.ActiveSessions()
	if err != nil {
		return nil, err
	}
	var out []*session.Popup
	for _, id := range ids {
		if only != nil && *only != id {
			continue
		}
		p, e := session.LaunchPrivatePopup(id, exe, choose, "notify")
		if p != nil {
			out = append(out, p)
		}
		err = errors.Join(err, e)
	}
	return out, err
}
