package config

import (
	"fmt"
	"testing"
)

func TestBackupDestinationApprovalScope(t *testing.T) {
	r := IgnoreRule{Path: "rsync", CommandLine: "rsync -a /home/u nas:backup", AccountID: "u", Baits: []string{"pw"}, Folders: []string{"/home/u"}, Starter: "nightly", StarterSHA256: "abc",
		Dest: &BackupDest{Kind: DestSSH, ID: "10.0.0.1:22"}}
	later := r
	later.Dest = &BackupDest{Kind: DestSSH, ID: "[fd00::1]:22"}
	if r.SameProgram(later) || r.ID() == later.ID() || r.Dest.Same(*later.Dest) {
		t.Fatal("unapproved private address")
	}
	d, ok := r.MergeBackupAddress(later)
	if !ok || !d.Same(*r.Dest) || !d.Same(*later.Dest) || len(r.Dest.Addrs) != 0 {
		t.Fatal("explicit second approval", d)
	}
	for _, a := range []string{"10.0.0.1:2222", "203.0.113.11:22", "10.0.0.2:22", "127.0.0.1:22", "nas:22", "0.0.0.0:22", "[fe80::1%en0]:22"} {
		if d.Same(BackupDest{Kind: DestSSH, ID: a}) {
			t.Fatal("unapproved endpoint", a)
		}
	}
	for _, change := range []func(*IgnoreRule){
		func(x *IgnoreRule) { x.AccountID = "other" }, func(x *IgnoreRule) { x.Baits = []string{"another"} },
		func(x *IgnoreRule) { x.StarterSHA256 = "changed" }, func(x *IgnoreRule) { x.Folders = []string{"/other"} },
		func(x *IgnoreRule) { x.CommandLine += " --other" }, func(x *IgnoreRule) { x.HostsKnown = true },
	} {
		x := later
		change(&x)
		if _, ok := r.MergeBackupAddress(x); ok {
			t.Fatal("merged different approval", x)
		}
	}
	for i := 2; i <= 15; i++ {
		later.Dest = &BackupDest{Kind: DestSSH, ID: fmt.Sprintf("10.0.0.%d:22", i)}
		r.Dest, ok = r.MergeBackupAddress(later)
		if !ok || len(r.Dest.Addrs) > MaxDestAddrs || !r.Dest.Same(*later.Dest) {
			t.Fatalf("address %d: %+v", i, r.Dest)
		}
	}
	if r.Dest.Same(BackupDest{Kind: DestSSH, ID: "10.0.0.1:22"}) {
		t.Fatal("oldest address retained")
	}
}
