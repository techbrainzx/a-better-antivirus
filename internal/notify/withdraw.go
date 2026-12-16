package notify

// A notification about an alert that waits for an answer goes away once
// that alert is answered, whatever answered it (the app, a popup, a
// notification's button, `aba kill`, `aba resume`, the desktop):
// left on screen and in the notification list it asks for something
// already done, and three of them stacked up say three things are still
// waiting.
//
// Such a notification is shown with a tag (AskingTag: the alert's ID, and
// the ID with "-r" for an older notification); the service, which
// sees every answer land in the alert's file, starts `aba notify` with
// Envelope.Withdraw in each session, and Withdraw (withdraw_<os>.go) takes
// down what carries those tags:
//   - Windows: a banner still on screen is taken down by the PowerShell
//     that showed it (ToastNotifier.Hide on that very toast, the only
//     documented way: see hideEventPrefix), which stays for that while
//     the banner can be up; then the toasts' Tag and Group ("aba") are
//     removed from the notification centre (ToastNotificationHistory.Remove);
//   - Linux: the IDs the desktop's notification service gave them,
//     written down per person (notesFile) and closed
//     (CloseNotification);
//   - macOS: the notifications ABA.app posted, by their identifier
//     (removeDeliveredNotificationsWithIdentifiers, and the older API's
//     list). One macOS showed through AppleScript instead (no ABA.app, or
//     macOS not letting it yet) is Script Editor's: nothing of ABA's can
//     take it down.
//
// What never carries a tag, so never goes this way: a notification that
// only tells (the program was killed already, a test, an Info note, the
// came-back toast of an answered alert), the news ones (the app arrived, a
// swapped wallet address) and any notice about ABA itself (not running,
// switched off: those don't come from `aba notify` with an alert at all).

import (
	"regexp"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// noteIDRe is what alerts.NewID makes (20261210-152500-7f3a): the only
// thing a tag is made of, so it's safe as a toast's Tag, a file line and a
// notification identifier.
var noteIDRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$`)

// previousSuffix marks a previous notification format;
// followSuffix a notification that only tells something more about it
// while it waits ("it tried to start again"): each has its own tag, so
// none replaces the alert's own notification, the one with its buttons
// (Windows and macOS replace a notification that has the same tag or
// identifier; Windows test 2026-12-10: the restart's toast took the catch's
// place and its buttons went with it). All go once the alert is answered.
const (
	previousSuffix = "-r"
	followSuffix   = "-f"
)

// AskingTag returns a tag only while the alert needs an answer.
func AskingTag(a *alerts.Alert) string {
	if a == nil || a.Test || a.Status == "resolved" || !noteIDRe.MatchString(a.ID) {
		return ""
	}
	return a.ID
}

// FollowUpTag is the tag of a notification that only tells more about a
// (it came back, and was frozen): "" unless a waits for an answer.
func FollowUpTag(a *alerts.Alert) string {
	if t := AskingTag(a); t != "" {
		return t + followSuffix
	}
	return ""
}

// ValidWithdraw: id is an alert ID a withdrawal may name.
func ValidWithdraw(id string) bool { return noteIDRe.MatchString(id) }

// validTag: tag is one AskingTag or FollowUpTag makes (an alert ID, maybe
// with one suffix): the only thing passed on as a tag.
func validTag(tag string) bool {
	for _, suf := range []string{previousSuffix, followSuffix} {
		if base, ok := strings.CutSuffix(tag, suf); ok {
			return noteIDRe.MatchString(base)
		}
	}
	return noteIDRe.MatchString(tag)
}

// tagsOf are the tags the notifications of alert id may carry.
func tagsOf(id string) []string { return []string{id, id + previousSuffix, id + followSuffix} }
