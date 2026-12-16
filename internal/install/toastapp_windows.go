package install

import (
	"bytes"
	_ "embed"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ABA's notifications show "ABA" and its gem as who they're from, not
// "Windows PowerShell" (the toast is shown by a fixed PowerShell script, see
// package notify): Windows takes the name and icon of a notification's app
// ID from HKLM\SOFTWARE\Classes\AppUserModelId\<ID> for a program that isn't
// a packaged app. Machine-wide and admin-only, like the program folder the
// icon is in. Without it (an install from before, not refreshed yet),
// notify falls back to PowerShell's ID, which Windows always shows.

// toastKeyPath is the app ID's key under HKLM.
const toastKeyPath = `SOFTWARE\Classes\AppUserModelId\` + paths.ToastAppID

// ToastIconName is the gem next to aba.exe, for the notifications.
const ToastIconName = "aba-icon.png"

//go:embed toast-icon.png
var toastIcon []byte

// registerToast puts the icon and the notifications' pictures in the
// program folder, names ABA's notification app ID and registers the link
// their buttons open (registerToastLink). Safe to repeat.
func (e appEntry) registerToast() error {
	if e.toastKey == "" {
		return nil
	}
	files := notify.ToastPictures()
	files[ToastIconName] = toastIcon
	for name, data := range files {
		if err := writeIfChanged(filepath.Join(e.dir, name), data); err != nil {
			return err
		}
	}
	if err := e.registerToastLink(); err != nil {
		return err
	}
	k, _, err := registry.CreateKey(e.root, e.toastKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for name, v := range map[string]string{"DisplayName": "ABA", "IconUri": filepath.Join(e.dir, ToastIconName)} {
		if err := k.SetStringValue(name, v); err != nil {
			return err
		}
	}
	return nil
}

func writeIfChanged(path string, data []byte) error {
	if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, data) {
		return nil
	}
	return os.WriteFile(path, data, 0o644)
}

// toastLinkKey is the aba-alert: link's key under root (Classes: Windows
// looks links up there).
const toastLinkKey = `SOFTWARE\Classes\` + notify.ProtocolScheme

// registerToastLink registers aba-alert:, the link a notification's buttons
// open: Windows hands it to the desktop app (aba-app.exe --toast "<link>"),
// which checks it, asks for administrator rights like the Start menu's ABA
// and opens on that alert (docs/notifications.md). Machine-wide and
// admin-only, like the app it starts.
func (e appEntry) registerToastLink() error {
	if e.linkKey == "" {
		return nil
	}
	k, _, err := registry.CreateKey(e.root, e.linkKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	err = errors.Join(k.SetStringValue("", "URL:ABA alert"), k.SetStringValue("URL Protocol", ""))
	k.Close()
	if err != nil {
		return err
	}
	c, _, err := registry.CreateKey(e.root, e.linkKey+`\shell\open\command`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.SetStringValue("", toastLinkCommand(e.app))
}

// toastLinkCommand is what Windows runs for an aba-alert: link.
func toastLinkCommand(app string) string { return `"` + app + `" --toast "%1"` }

func (e appEntry) unregisterToast() error {
	if e.toastKey == "" {
		return nil
	}
	var errs []error
	keys := []string{e.toastKey}
	if e.linkKey != "" {
		keys = append(keys, e.linkKey+`\shell\open\command`, e.linkKey+`\shell\open`, e.linkKey+`\shell`, e.linkKey)
	}
	for _, key := range keys {
		if err := registry.DeleteKey(e.root, key); err != nil && !errors.Is(err, registry.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
