package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestValidPageMark(t *testing.T) {
	good := map[string][]string{
		PageMarkOff:           {"0", "1765700000000"},
		PageMarkHomeReview:    {`{"at":1765700000000,"baits":"3/3/3","level":1,"traps":"11-0-1","caught":0,"verify":""}`},
		PageMarkStartupReview: {"v1-windows-2026-12-01T00:00:00Z|", "v1-darwin-x|0123456789abcdef:0123456789abcdef:1,fedcba9876543210:0000000000000000:0"},
		PageMarkHints:         {"dns-beside"},
	}
	for name, vs := range good {
		for _, v := range vs {
			if err := ValidPageMark(name, v); err != nil {
				t.Errorf("%s %q: %v", name, v, err)
			}
		}
	}
	bad := map[string][]string{
		PageMarkOff:           {"", "-1", "9e15", "12345678901234567", "1 2"},
		PageMarkHomeReview:    {"", "[]", "null", "x", "{" + strings.Repeat(" ", 1100) + "}"},
		PageMarkStartupReview: {"", "list", "a b|", "l|0123456789abcdef:0123456789ABCDEF:1", "l|0123456789abcdef:0123456789abcdef:2", "l|" + strings.Repeat("0123456789abcdef:0123456789abcdef:1,", 300) + "0123456789abcdef:0123456789abcdef:1"},
		"welcomed":            {"1"},
		// (only the "nothing is wrong" kinds: never a warning, never twice, nothing else)
		PageMarkHints: {"", "dns-beside,", "dns-beside,dns-beside", "netshield.port53", "defender-off", "DNS-BESIDE", " dns-beside"},
	}
	for name, vs := range bad {
		for _, v := range vs {
			if ValidPageMark(name, v) == nil {
				t.Errorf("%s %q: accepted", name, v)
			}
		}
	}
}

// Only checked marks are saved or read back: a damaged or hand-made file
// passes nothing on that the page would trust.
func TestPageMarksFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "page-marks.json")
	if m := loadPageMarksAt(p); len(m) != 0 {
		t.Fatalf("none yet: %v", m)
	}
	if err := setPageMarkAt(p, PageMarkOff, "1765700000000"); err != nil {
		t.Fatal(err)
	}
	if err := setPageMarkAt(p, PageMarkOff, "9e15"); err == nil {
		t.Error("an invalid value was saved")
	}
	if err := setPageMarkAt(p, PageMarkHomeReview, `{"at":5}`); err != nil {
		t.Fatal(err)
	}
	m := loadPageMarksAt(p)
	if m[PageMarkOff] != "1765700000000" || m[PageMarkHomeReview] != `{"at":5}` || len(m) != 2 {
		t.Errorf("read back %v", m)
	}
	os.WriteFile(p, []byte(`{"off":"9000000000000000000","home-review":"{\"at\":1}","other":"x"}`), 0o600)
	if m := loadPageMarksAt(p); len(m) != 1 || m[PageMarkHomeReview] != `{"at":1}` {
		t.Errorf("hand-made file: %v", m)
	}
	os.WriteFile(p, []byte(`not json`), 0o600)
	if m := loadPageMarksAt(p); len(m) != 0 {
		t.Errorf("damaged file: %v", m)
	}
}

// A mark dated later than now would hide what happens until then: the
// service refuses it, and one already saved is left out.
func TestPageMarksNotLaterThanNow(t *testing.T) {
	now := time.UnixMilli(1765700000000)
	pageMarkNow = func() time.Time { return now }
	t.Cleanup(func() { pageMarkNow = time.Now })
	later := strconv.FormatInt(now.Add(time.Hour).UnixMilli(), 10)
	if err := ValidPageMark(PageMarkOff, later); err == nil {
		t.Error("off in the future passed")
	}
	if err := ValidPageMark(PageMarkOff, strconv.FormatInt(now.UnixMilli(), 10)); err != nil {
		t.Errorf("off now: %v", err)
	}
	for _, v := range []string{
		`{"at":` + later + `}`,
		`{"at":1,"caught":` + later + `}`,
		`{"at":1,"other":1}`,
		`{"at":"1"}`,
		`{"baits":"1/1/1"}`,
		`{"at":1}{"at":1}`,
	} {
		if err := ValidPageMark(PageMarkHomeReview, v); err == nil {
			t.Errorf("home-review %s passed", v)
		}
	}
	p := filepath.Join(t.TempDir(), "page-marks.json")
	os.WriteFile(p, []byte(`{"off":"`+later+`","home-review":"{\"at\":1}"}`), 0o600)
	if m := loadPageMarksAt(p); m[PageMarkOff] != "" || m[PageMarkHomeReview] == "" {
		t.Errorf("loaded %v", m)
	}
}
