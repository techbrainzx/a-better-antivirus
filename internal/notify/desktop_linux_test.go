package notify

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// The shared popup text names its answers "Yes = …"; on Linux they become
// buttons with those words, and the lines a plain list.
func TestButtonsFromMessageBoxText(t *testing.T) {
	text := "x was frozen.\n\nKill it?\nYes = Kill it (recommended)\nNo = It's mine: unfreeze it (this time only)\nCancel = Decide later (it stays frozen)\n\nIt isn't signed."
	body, as := buttons(text, mbYesNoCancel|mbIconError)
	var labels []string
	for _, a := range as {
		labels = append(labels, a.label)
	}
	if got := strings.Join(labels, ", "); got != "Kill it, It's mine, Decide later" {
		t.Fatalf("labels %q", got)
	}
	if as[0].id != idYes || as[1].id != idNo || as[2].id == idYes || as[2].id == idNo {
		t.Fatalf("answers %+v", as)
	}
	if strings.Contains(body, "Yes =") || !strings.Contains(body, "• It's mine: unfreeze it (this time only)") {
		t.Fatalf("body %q", body)
	}
	if _, as := buttons("just this", mbOK|mbIconInfo); len(as) != 0 {
		t.Fatalf("an OK box has no buttons: %+v", as)
	}
	_, as = buttons("Restore?\nYes = Restore the internet now (only if you're sure)\nNo = Keep it isolated", mbYesNo|mbIconError)
	if as[0].label != "Restore the internet now" || as[1].label != "Keep it isolated" {
		t.Fatalf("labels %+v", as)
	}
}

// A popup whose unit is stopped (its alert was dealt with in the app) takes
// its notification down: GNOME would keep it, and show it later.
func TestPopupToldToGoClosesItsNotification(t *testing.T) {
	stop := make(chan os.Signal, 1)
	var closed []uint32
	d := &desktop{sig: make(chan *dbus.Signal), stop: stop, closer: func(id uint32) { closed = append(closed, id) }}
	stop <- syscall.SIGTERM
	if key := d.wait(7, time.Hour); key != "" {
		t.Fatalf("answer %q", key)
	}
	if len(closed) != 1 || closed[0] != 7 {
		t.Fatalf("closed %v", closed)
	}
}
