package service

import (
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
)

// A bait kept open after a catch (docs/test-runs/2026-12-10-realdata-fast.md,
// "A bait kept open after a catch"). A program frozen in the middle of
// reading a bait still has it open, and so does the file server for one
// that read it through a share (\\localhost\C$): while anything has the
// bait open, its instant guard can't be put back, and a second reader is
// only heard through the event log, seconds later (Windows logs no read
// through a share at all). So ABA takes the bait back: it closes the frozen
// program's own handles to that bait, and the file server's opens of it.
// Only ever a bait's, and only a program ABA froze for that bait, or the
// server's list for that bait's path: nothing else of anything is touched.

// heldBy is one program that keeps a bait open: frozen says ABA froze it
// for this bait (the frozen record's alert is about it).
type heldBy struct {
	pid    uint32
	frozen bool
}

// takeBack is which of the programs keeping a bait open ABA closes the bait
// in: those it froze for that bait, never another program (a real app's own
// open of its own file; one ABA froze for something else).
func takeBack(holders []heldBy) []uint32 {
	var out []uint32
	for _, h := range holders {
		if h.frozen && h.pid > 4 {
			out = append(out, h.pid)
		}
	}
	return out
}

// frozenFor says, from the frozen list, whether pid (started at ct) is a
// program ABA froze for an alert about the bait at path (alertBaits: an
// alert's bait paths), and which alert.
func frozenFor(st *config.State, pid uint32, ct int64, path string, alertBaits func(id string) []string, same func(a, b string) bool) (string, bool) {
	if st == nil || ct == 0 {
		return "", false
	}
	for _, f := range st.Frozen {
		if f.PID != pid || f.CreateTime != ct || f.AlertID == "" {
			continue
		}
		for _, p := range alertBaits(f.AlertID) {
			if same(p, path) {
				return f.AlertID, true
			}
		}
	}
	return "", false
}

// shareCall is what ABA does about the file server's opens of a bait.
type shareCall struct {
	close []uint32 // the server's opens to close
	fold  string   // every one is from this PC, and the read was caught: that catch's alert (a line in the log, no second alert)
	alert bool     // otherwise: an alert of its own, naming whose they were (who)
	who   string
}

// decideShare: every open of the bait the server has is closed. They fold
// into the catch when they're all from this PC and ABA caught a read of
// that bait (caught: its alert); anything else (another computer on the
// network, or a program here no guard caught) is an alert that says whose
// they were.
func decideShare(hs []loopback.Holder, caught string) shareCall {
	var c shareCall
	here := true
	for _, h := range hs {
		c.close = append(c.close, h.ID)
		here = here && h.Here && len(h.From) == 0
	}
	if len(hs) == 0 {
		return c
	}
	if here && caught != "" {
		c.fold = caught
		return c
	}
	c.alert, c.who = true, shareWho(hs)
	return c
}

// shareWho says whose the server's opens were, in plain words: "the
// account bob, from another computer (192.168.1.20)", "the account bob,
// from this PC".
func shareWho(hs []loopback.Holder) string {
	seen := map[string]bool{}
	var parts []string
	for _, h := range hs {
		acct := "an account it couldn't name"
		if h.User != "" {
			acct = "the account " + h.User
		}
		var where []string
		if h.Here {
			where = append(where, "this "+platform.PC)
		}
		switch len(h.From) {
		case 0:
		case 1:
			where = append(where, "another computer ("+h.From[0]+")")
		default:
			where = append(where, "other computers ("+strings.Join(h.From, ", ")+")")
		}
		s := acct
		if len(where) > 0 {
			s += ", from " + strings.Join(where, " or ")
		}
		if !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// shareOf is an alert's record of whose the server's opens were.
func shareOf(hs []loopback.Holder, recovery string) *alerts.Share {
	sh := &alerts.Share{Recovery: recovery}
	for _, h := range hs {
		if h.User != "" && !slices.Contains(sh.Users, h.User) {
			sh.Users = append(sh.Users, h.User)
		}
		for _, f := range h.From {
			if !slices.Contains(sh.From, f) {
				sh.From = append(sh.From, f)
			}
		}
		sh.Here = sh.Here || h.Here
		if !slices.ContainsFunc(sh.Sources, func(source alerts.ShareSource) bool {
			return h.User == source.User && h.Here == source.Here && slices.Equal(h.From, source.From)
		}) {
			sh.Sources = append(sh.Sources, alerts.ShareSource{User: h.User, From: slices.Clone(h.From), Here: h.Here})
		}
	}
	return sh
}

// Only a successful Arm confirms protection. A client can keep its
// own open after the server has closed its copy.
func shareRecovery(c shareCall, check shareCheck) string {
	switch {
	case check.stillOpen != 0:
		return alerts.ShareOpen
	case !check.clear():
		return alerts.ShareUnverified
	case check.closed < len(c.close):
		return alerts.ShareUnlisted
	default:
		return alerts.ShareClosed
	}
}

// shareSummary is the alert's sentence for the server's opens of a bait no
// catch covers.
func shareSummary(c shareCall, hs []loopback.Holder, check shareCheck) string {
	remote := false
	for _, h := range hs {
		remote = remote || len(h.From) > 0
	}
	s := "It was opened through this " + platform.PC + "'s shared folders by " + c.who + ". "
	if remote {
		s += "Fake secrets read from another computer mean someone there is going through this " + platform.PC + ": if you don't know that computer or account, unplug this " + platform.PC + " from the network and change that account's password. "
	} else {
		s += "A program on this " + platform.PC + " read it through the " + platform.PC + "'s own share (\\\\localhost), and ABA couldn't tell which program. "
	}
	switch shareRecovery(c, check) {
	case alerts.ShareOpen:
		return s + "Windows couldn't close every shared copy. ABA will keep trying to guard the bait."
	case alerts.ShareUnlisted:
		return s + "Windows no longer lists a shared copy. ABA will check that it can guard the bait again."
	case alerts.ShareClosed:
		return s + "Windows closed the shared file. ABA will check that it can guard the bait again."
	default:
		return s + "Windows couldn't confirm the shared file stayed closed. ABA will keep trying to guard the bait."
	}
}

// isBaitHandle says whether a file a frozen program has open (name: its
// path as Windows says it; hid: its identity, "" if that couldn't be read)
// is the bait at path (id: the bait's identity, idOK if it was read). The
// same file by identity is it (a hard link, an 8.3 name: any name). A name
// through this PC's own share (local: the file on this PC a network name
// is) is it when that file is the bait, whatever identity the share gave.
// A name alone counts only when no identity could be read at all.
func isBaitHandle(name, hid, path, id string, idOK bool, local func(string) (string, bool), same func(a, b string) bool) bool {
	if idOK && hid != "" && hid == id {
		return true
	}
	if name == "" {
		return false
	}
	if l, ok := local(name); ok {
		return same(l, path)
	}
	return hid == "" && same(name, path)
}

// blockedHolder is a program that keeps a bait open after it was read,
// as onBlocked sees it: frozen by ABA; windows: one of Windows' own signed
// programs where Windows keeps them that doesn't run what it's given
// (engine.WindowsFront: the search indexer, Defender's scan).
type blockedHolder struct {
	pid             uint32
	image           string
	frozen, windows bool
}

// sortBlocked sorts the programs keeping a bait from being guarded:
// who (named in the "held open" alert), stuck (frozen by ABA, and couldn't
// be taken back: their own alert), quiet (Windows' own programs doing
// their job: the search indexer reads every new file, and holds it a
// while; a log line, never an alert: test beta.22, SearchProtocolHost
// after a catch), and the file server (pid 4).
func sortBlocked(hs []blockedHolder) (who, stuck, quiet []string, server bool) {
	for _, h := range hs {
		switch {
		case h.frozen:
			stuck = append(stuck, filepath.Base(h.image)+" (pid "+strconv.FormatUint(uint64(h.pid), 10)+")")
		case h.pid == 4:
			server = true
			who = append(who, "Windows' file server (for a program reading it through a network share)")
		case h.windows:
			quiet = append(quiet, filepath.Base(h.image)+" (pid "+strconv.FormatUint(uint64(h.pid), 10)+")")
		default:
			who = append(who, h.image+" (pid "+strconv.FormatUint(uint64(h.pid), 10)+")")
		}
	}
	return
}
