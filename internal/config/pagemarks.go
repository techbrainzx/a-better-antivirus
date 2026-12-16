package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// PageMarks are what the app's pages remember the person saw or reviewed,
// by name (paths.PageMarksFile). They used to live in the page's own web
// storage, which any program running as the person can write: a value
// written there could hide "ABA was stopped" or a change on Home or the
// Startup screen. Here only ABA (an administrator) writes them, through
// the app's page-mark action (`aba page-mark`), and each is checked.
type PageMarks map[string]string

// The page marks there are:
//
//   - PageMarkOff: Home's "ABA was stopped" was seen ("Got it") up to this
//     time (Unix milliseconds of the latest stop's start).
//   - PageMarkHomeReview: Home's "What changed" checkpoint the person
//     marked as reviewed (a small JSON object: js/home-review.js).
//   - PageMarkStartupReview: the Startup screen's reviewed entries:
//     "<list>|<item>:<key>:<0|1>,..." (the list's name, then each item's ID,
//     the first 16 characters of its review key, and whether it was on).
//   - PageMarkHints: Home's "just so you know" lines the person dismissed
//     for good ("×"), by kind, comma separated ("dns-beside"). Only kinds
//     in DismissableHints: a line that means protection is reduced can't
//     be hidden this way.
const (
	PageMarkOff           = "off"
	PageMarkHomeReview    = "home-review"
	PageMarkStartupReview = "startup-review"
	PageMarkHints         = "hints"
)

var DismissableHints = map[string]bool{"dns-beside": true}

// MaxPageMark is the longest a page mark may be (the app's actions take at
// most 8 KiB).
const MaxPageMark = 8 << 10

var (
	pageMarkMillisRe  = regexp.MustCompile(`^[0-9]{1,16}$`)
	pageMarkStartupRe = regexp.MustCompile(`^[A-Za-z0-9._:+-]{1,80}\|([0-9a-f]{16}:[0-9a-f]{16}:[01](,[0-9a-f]{16}:[0-9a-f]{16}:[01])*)?$`)
)

// pageMarkNow is the clock page marks are checked against (tests set it).
var pageMarkNow = time.Now

// pageMarkSkew is how far ahead of this computer's clock a page's time may
// be (the page and ABA read the same clock; this only allows for rounding).
const pageMarkSkew = time.Minute

// notLater says whether ms (Unix milliseconds) isn't after now: a mark
// dated later would keep hiding what happens until then.
func notLater(ms int64) bool { return ms <= pageMarkNow().Add(pageMarkSkew).UnixMilli() }

// homeReview is the checkpoint js/home-review.js saves, and nothing else.
type homeReview struct {
	At     *int64  `json:"at"`
	Baits  *string `json:"baits"`
	Level  *int    `json:"level"`
	Traps  *string `json:"traps"`
	Caught *int64  `json:"caught"`
	Verify *string `json:"verify"`
}

// ValidPageMark says why value can't be page mark name (nil: it can).
func ValidPageMark(name, value string) error {
	switch name {
	case PageMarkOff:
		ms, err := strconv.ParseInt(value, 10, 64)
		if !pageMarkMillisRe.MatchString(value) || err != nil {
			return errors.New("off takes a time in milliseconds")
		}
		if !notLater(ms) {
			return errors.New("off can't be later than now")
		}
	case PageMarkHomeReview:
		var o homeReview
		dec := json.NewDecoder(strings.NewReader(value))
		dec.DisallowUnknownFields()
		if len(value) > 1024 || dec.Decode(&o) != nil || dec.More() || o.At == nil || *o.At <= 0 {
			return errors.New("home-review takes Home's checkpoint")
		}
		if !notLater(*o.At) || o.Caught != nil && !notLater(*o.Caught) {
			return errors.New("home-review can't be later than now")
		}
	case PageMarkStartupReview:
		if len(value) > MaxPageMark || !pageMarkStartupRe.MatchString(value) {
			return errors.New("startup-review takes a list's name and its reviewed entries")
		}
	case PageMarkHints:
		seen := map[string]bool{}
		for _, k := range strings.Split(value, ",") {
			if !DismissableHints[k] || seen[k] {
				return errors.New("hints takes the kinds of Home line that may be dismissed, each once")
			}
			seen[k] = true
		}
	default:
		return fmt.Errorf("no page mark %q", name)
	}
	return nil
}

// LoadPageMarks reads the page marks (none: an empty set). One that isn't
// valid is left out, never passed on.
func LoadPageMarks() PageMarks { return loadPageMarksAt(paths.PageMarksFile()) }

func loadPageMarksAt(path string) PageMarks {
	out := PageMarks{}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4*MaxPageMark {
		return out
	}
	var in map[string]string
	if json.Unmarshal(b, &in) != nil {
		return out
	}
	for k, v := range in {
		if ValidPageMark(k, v) == nil {
			out[k] = v
		}
	}
	return out
}

// SetPageMark checks and saves page mark name (needs an administrator: the
// file is in the data folder).
func SetPageMark(name, value string) error { return setPageMarkAt(paths.PageMarksFile(), name, value) }

func setPageMarkAt(path, name, value string) error {
	if err := ValidPageMark(name, value); err != nil {
		return err
	}
	m := loadPageMarksAt(path)
	m[name] = value
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return paths.WritePrivateAtomic(path, b)
}
