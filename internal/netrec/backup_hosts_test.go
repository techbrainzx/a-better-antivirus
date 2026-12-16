package netrec

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestBackupHostsOnlyUseThisRunsEvidence(t *testing.T) {
	start := time.Unix(50, 0)
	r := Result{Running: true, Began: start.Add(-time.Second), Sends: []Send{
		{Name: "…", Remote: netip.MustParseAddrPort("192.0.2.1:443"), names: []string{"backup.example.", "archive.example", "BACKUP.example"}},
		{Name: "unrelated.example", global: "unrelated.example", Remote: netip.MustParseAddrPort("192.0.2.3:443"), names: []string{""}},
	}}
	hosts, known := r.backupHosts(start)
	if !known || !slices.Equal(hosts, []string{"192.0.2.3", "archive.example", "backup.example"}) {
		t.Fatalf("hosts %v known %t", hosts, known)
	}
	for _, damage := range []func(*Result){
		func(x *Result) { x.Began = start.Add(time.Second) },
		func(x *Result) { x.Forgot = start },
		func(x *Result) { x.Lapses = []Lapse{{From: start}} },
		func(x *Result) { x.Behind = true },
		func(x *Result) { x.Sends = []Send{{Name: "missing.example"}} },
	} {
		x := r
		damage(&x)
		if _, ok := x.backupHosts(start); ok {
			t.Fatal("accepted incomplete network record")
		}
	}
	r.Sends = nil
	if hosts, ok := r.backupHosts(start); !ok || len(hosts) != 0 {
		t.Fatal("a complete quiet run should be known")
	}
}

func TestBackupHostsPinStartAndLookupTime(t *testing.T) {
	r := New()
	r.Began(t0, nil)
	r.StartedSeq(10, 1, t0, "backup", 11, 1)
	r.Send(t0.Add(time.Second), 10, remote, 1, false, false)
	r.Resolved(t0.Add(2*time.Second), 10, "later.example", []netip.Addr{remote.Addr()})
	childAddr := netip.MustParseAddrPort("192.0.2.7:443")
	r.StartedFrom(12, 10, 10, t0.Add(time.Second), "helper", 21, 11)
	r.Send(t0.Add(2*time.Second), 12, childAddr, 10, false, false)
	r.StartedFrom(13, 10, 8, t0.Add(time.Second), "unrelated", 23, 11)
	r.Send(t0.Add(2*time.Second), 13, netip.MustParseAddrPort("192.0.2.8:443"), 10, false, false)
	end := t0.Add(3 * time.Second)
	if hosts, ok := r.BackupHosts(10, t0, end); !ok || !slices.Equal(hosts, []string{remote.Addr().String(), childAddr.Addr().String()}) {
		t.Fatalf("attributed destinations %v, known %t", hosts, ok)
	}
	for _, start := range []time.Time{time.Time{}, t0.Add(time.Microsecond)} {
		if _, ok := r.BackupHosts(10, start, end); ok {
			t.Fatal("trusted a different run")
		}
	}
	if _, ok := r.BackupHosts(999, t0, end); ok {
		t.Fatal("no matching process is not evidence of a quiet run")
	}
}
