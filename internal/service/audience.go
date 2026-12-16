package service

import (
	"encoding/json"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// An alert can cover more than one profile. IDs come from the recorded
// bait owner, never an account name supplied by a program.
type audience map[string]bool

func audienceOf(a *alerts.Alert) audience {
	var owners audience
	if a == nil {
		return nil
	}
	for _, hit := range a.Baits {
		key := hit.AccountID
		if key == "" {
			key = config.BaitAccountKey(hit.ID)
		}
		if key != "" {
			if owners == nil {
				owners = audience{}
			}
			owners[key] = true
		}
	}
	return owners
}

func (owners audience) visible(sid string, admin bool) bool {
	return len(owners) == 0 || admin || (sid != "" && owners[config.AccountID(sid)])
}

func (owners audience) payload(sid string, admin bool, full, limited []byte) []byte {
	if !owners.visible(sid, admin) {
		return nil
	}
	if len(owners) == 0 || admin {
		return full
	}
	return limited
}

func (s *server) alertPopups(a *alerts.Alert, only *uint32, input []byte) ([]*session.Popup, error) {
	owners := audienceOf(a)
	if len(owners) == 0 {
		if only == nil {
			return session.LaunchPopup(s.cliExe, input, "notify")
		}
		p, err := session.LaunchPopupIn(*only, s.cliExe, input, "notify")
		if p == nil {
			return nil, err
		}
		return []*session.Popup{p}, err
	}
	limited, err := accountNotice(a, notify.PickedLanguage())
	if err != nil {
		return nil, err
	}
	return privatePopups(only, s.cliExe, func(sid string, admin bool) []byte { return owners.payload(sid, admin, input, limited) })
}

func accountNotice(a *alerts.Alert, lang string) ([]byte, error) {
	if a == nil || a.Status == "resolved" || (a.Tier == config.TierInfo && !a.Test) {
		return nil, nil
	}
	plan := notify.AccountNotice()
	if a.Test {
		plan = notify.Plan{Style: notify.StyleTest, Head: notify.Msg{Key: "head.test.read"}, Body: []notify.Msg{{Key: "why.test"}}}
	}
	// Build from scratch. ToastAlert would still carry the program title.
	return json.Marshal(notify.Envelope{
		Alert:     &alerts.Alert{ID: a.ID, Status: a.Status, Tier: a.Tier, Test: a.Test},
		ToastOnly: true, Toast: &plan, Lang: lang,
	})
}
