package service

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The honey hosts named on a command line, however the tool is told them;
// never a name that only looks like one.
func TestHoneyNamesOnACommandLine(t *testing.T) {
	const dom = "marsh-k7q2.internal"
	honey := func(n string) bool { return strings.HasSuffix(n, "."+dom) }
	for cmd, want := range map[string][]string{
		`nslookup files.marsh-k7q2.internal`:                              {"files." + dom},
		`C:\Windows\System32\PING.EXE -n 1 GIT.MARSH-K7Q2.INTERNAL.`:      {"git." + dom},
		`curl -s https://nas.marsh-k7q2.internal:8443/x?y=1`:              {"nas." + dom},
		`powershell -c "Resolve-DnsName -Name 'vpn.marsh-k7q2.internal'"`: {"vpn." + dom},
		`ssh deploy@git.marsh-k7q2.internal`:                              {"git." + dom},
		`net use \\nas.marsh-k7q2.internal\share`:                         {"nas." + dom},
		`dig files.marsh-k7q2.internal files.marsh-k7q2.internal`:         {"files." + dom},
		`host xmarsh-k7q2.internal`:                                       nil,
		`nslookup files.marsh-k7q3.internal`:                              nil,
		`notepad C:\Users\me\Documents\passwords.txt`:                     nil,
	} {
		got := honeyNamesIn(cmd, honey)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", cmd, got, want)
		}
	}
	if honeyNamesIn("nslookup files."+dom, nil) != nil {
		t.Error("no honey hosts: named one")
	}
}

// A quick tool that ends while the start record looks at it: its start
// time was read first, so what was read is still tied to it.
func TestStartSeenReadsTheStartTimeFirst(t *testing.T) {
	gone := false
	startOf := func(uint32) (int64, error) {
		if gone {
			return 0, errors.New("gone")
		}
		return 4242, nil
	}
	look := func(uint32) (string, string) { return "/usr/bin/nslookup", "" }
	cmdOf := func(uint32) (string, error) {
		defer func() { gone = true }() // (it ends right after)
		return "nslookup files.x.internal", nil
	}
	ct, image, cmd := startSeen(7, true, startOf, look, cmdOf)
	if ct != 4242 || image != "/usr/bin/nslookup" || cmd != "nslookup files.x.internal" {
		t.Fatalf("got %d %q %q", ct, image, cmd)
	}
	// No honey hosts: nothing more is read than the look.
	gone = false
	if ct, _, cmd := startSeen(7, false, startOf, look, func(uint32) (string, error) { t.Fatal("read"); return "", nil }); ct != 0 || cmd != "" {
		t.Fatalf("read without honey hosts: %d %q", ct, cmd)
	}
}
