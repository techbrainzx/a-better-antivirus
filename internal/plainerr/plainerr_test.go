package plainerr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

var errSentinel = errors.New("a package's own failure")

func init() { Recognize(Is(Busy, errSentinel)) }

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want Cause
	}{
		{"nil", nil, ""},
		{"plain", errors.New("something odd"), Unknown},
		{"new", New(Busy, "cannot read this file"), Busy},
		{"wrapped by fmt", fmt.Errorf("checking: %w", New(DiskFull, "429")), DiskFull},
		{"the innermost wins", Wrap(UpdateDownload, fmt.Errorf("x: %w", Wrap(UpdateVerify, errors.New("bad signature")))), UpdateVerify},
		{"unknown inside a known", Wrap(AlreadyOpen, Wrap(Unknown, errors.New("?"))), AlreadyOpen},
		{"joined", errors.Join(errors.New("a"), Wrap(NotAdmin, errors.New("b"))), NotAdmin},
		{"a recogniser", fmt.Errorf("doing it: %w", errSentinel), Busy},
		{"disk full", &os.PathError{Op: "write", Path: "x", Err: errnoNoSpace}, DiskFull},
		{"deadline", fmt.Errorf("asking: %w", context.DeadlineExceeded), TimedOut},
		{"port taken", &net.OpError{Op: "listen", Net: "udp", Err: os.NewSyscallError("bind", errnoAddrInUse)}, AddressInUse},
		{"no DNS", &net.DNSError{Err: "no such host", Name: "update.abetterantivirus.com"}, Offline},
		{"can't dial", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: refused")}, Offline},
		{"unreachable", os.NewSyscallError("connect", errnoNetUnreach), Offline},
	} {
		if got := Classify(c.err); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if !slices.Contains(All, Unknown) || len(All) != len(uniq(All)) {
		t.Errorf("All: %v", All)
	}
}

func uniq(cs []Cause) []Cause {
	out := slices.Clone(cs)
	slices.Sort(out)
	return slices.Compact(out)
}

// Never English matching: the same words without a cause are unknown.
func TestNoTextMatching(t *testing.T) {
	for _, s := range []string{"disk is full", "access is denied", "cannot read this file", "address already in use"} {
		if c := Classify(errors.New(s)); c != Unknown {
			t.Errorf("%q: %s", s, c)
		}
	}
	_ = syscall.Errno(0)
}

func TestScrub(t *testing.T) {
	for in, gone := range map[string]string{
		"POST https://discord.com/api/webhooks/123456/abcdefTOKEN: 401":              "abcdefTOKEN",
		"POST https://hooks.slack.com/services/T0/B0/XYZSECRET: 404":                 "XYZSECRET",
		"https://ntfy.sh/my-secret-topic-7f3a: 429 Too Many Requests":                "my-secret-topic-7f3a",
		"x-apikey: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "0123456789abcdef0123",
		"GET /api?token=SECRETVALUE&x=1":                                             "SECRETVALUE",
		"password=hunter2 rejected":                                                  "hunter2",
	} {
		out := Scrub(in)
		if strings.Contains(out, gone) || !strings.Contains(out, "…") {
			t.Errorf("%q -> %q", in, out)
		}
	}
	if got := Scrub("ABA can't open: C:\\ProgramData\\FileAccessMonitor: may be changed by S-1-5-21-1-2-3-1002 (0x1f01ff)"); !strings.Contains(got, "S-1-5-21-1-2-3-1002") {
		t.Errorf("what isn't secret stays: %q", got)
	}
	if Details(nil) != "" || Details(errors.New(" x ")) != "x" {
		t.Error("Details")
	}
}

// Every cause has words on every system, and the steps a button can't do.
func TestEveryCauseHasWords(t *testing.T) {
	for _, goos := range []string{"windows", "darwin", "linux"} {
		for _, c := range All {
			if only := map[Cause]string{FolderAccess: "windows", FullDiskAccess: "darwin"}[c]; only != "" && only != goos {
				continue // (that system's own cause)
			}
			e := LookupFor(c, goos)
			if e.Cause != c || e.What == "" {
				t.Errorf("%s %s: %+v", goos, c, e)
			}
			for _, s := range append([]string{e.What, e.Why}, e.Steps...) {
				if strings.Contains(s, "S-1-5") || strings.Contains(s, "0x") || strings.Contains(strings.ToLower(s), "error code") {
					t.Errorf("%s %s: a code in the words: %q", goos, c, s)
				}
				if goos != "windows" && (strings.Contains(s, "Windows Security") || strings.Contains(s, "File Explorer")) {
					t.Errorf("%s %s: Windows words: %q", goos, c, s)
				}
				if goos == "windows" && strings.Contains(s, "System Settings") {
					t.Errorf("%s %s: Mac words: %q", goos, c, s)
				}
			}
		}
	}
	if got := Explain(errors.New("odd")); got != "" {
		t.Errorf("unknown: %q", got)
	}
	got := Explain(fmt.Errorf("x: %w", New(DataFolderOpen, "may be changed by S-1-5-21-9")))
	if !strings.Contains(got, "\n  - ") || strings.Contains(got, "S-1-5") {
		t.Errorf("explain: %q", got)
	}
}
