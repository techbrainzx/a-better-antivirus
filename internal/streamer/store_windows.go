package streamer

import (
	"golang.org/x/sys/windows/registry"
)

// The person's own registry (HKCU): written by the app, the icon in the
// taskbar and nothing else; read by them and the notifications. Fixed value
// names only (a key redirected elsewhere gets these three values, nothing
// more).
const regKey = `Software\ABA\Streamer`

// Load is the person's setting (off when there's none).
func Load() Setting {
	k, err := registry.OpenKey(registry.CURRENT_USER, regKey, registry.QUERY_VALUE)
	if err != nil {
		return Setting{}
	}
	defer k.Close()
	var s Setting
	if v, _, err := k.GetIntegerValue("On"); err == nil {
		s.On = v == 1
	}
	if v, _, err := k.GetIntegerValue("Auto"); err == nil {
		s.Auto = v == 1
	}
	if v, _, err := k.GetStringValue("Snooze"); err == nil && len(v) <= 300 {
		s.Snooze = v
	}
	return s
}

// Save keeps s as the person's setting.
func Save(s Setting) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, regKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	b := func(v bool) uint32 {
		if v {
			return 1
		}
		return 0
	}
	if err := k.SetDWordValue("On", b(s.On)); err != nil {
		return err
	}
	if err := k.SetDWordValue("Auto", b(s.Auto)); err != nil {
		return err
	}
	return k.SetStringValue("Snooze", s.Snooze)
}
