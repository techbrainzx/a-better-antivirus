package provenance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// startFake turns the background check on with a stand-in for the
// system's check, as if the service had just started.
func startFake(t *testing.T, file string, check func(string) (revAnswer, string)) {
	t.Helper()
	rev.mu.Lock()
	if rev.jobs != nil {
		close(rev.jobs)
	}
	rev.on, rev.m, rev.jobs, rev.check, rev.changed = false, nil, nil, check, nil
	rev.mu.Unlock()
	saved := osRevocationCheck
	if saved == nil {
		osRevocationCheck = check
	}
	t.Cleanup(func() {
		osRevocationCheck = saved
		rev.mu.Lock()
		if rev.jobs != nil {
			close(rev.jobs)
		}
		rev.on, rev.m, rev.jobs, rev.check = false, nil, nil, nil
		rev.mu.Unlock()
	})
	StartRevocationChecks(file, t.Logf)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited too long for %s", what)
}

// The answer is never waited for: a signature counts as before until the
// system's check says it was cancelled, from then on (also after a
// restart) it doesn't.
func TestCancelledSignatureFoundInTheBackground(t *testing.T) {
	file := filepath.Join(t.TempDir(), "revoked.json")
	release := make(chan struct{})
	var asked sync.Map
	startFake(t, file, func(path string) (revAnswer, string) {
		asked.Store(path, true)
		<-release
		if path == "/stolen" {
			return revRevoked, ""
		}
		return revGood, ""
	})
	start := time.Now()
	if revoked("cert:aa", "/stolen", "Some Vendor") || revoked("cert:bb", "/fine", "Other") {
		t.Fatal("cancelled before the system said so")
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("the answer was waited for")
	}
	close(release)
	waitFor(t, "the answer", func() bool { return revoked("cert:aa", "/stolen", "Some Vendor") })
	if revoked("cert:bb", "/fine", "Other") {
		t.Fatal("a signature that stands, taken for cancelled")
	}
	// Every file of that certificate, and the Result it gives.
	r := withKey(Result{Signed: true, Valid: true, Signer: "Some Vendor"}, "cert:aa")
	if !revoked(r.revKey, "/another-file-same-cert", r.Signer) {
		t.Fatal("another file with that certificate")
	}
	m := markRevoked(r)
	if m.Valid || !m.Signed || !m.Revoked || m.Error != RevokedError {
		t.Fatalf("%+v", m)
	}
	// Kept across a restart.
	var keys []string
	b, _ := os.ReadFile(file)
	if json.Unmarshal(b, &keys) != nil || len(keys) != 1 || keys[0] != "cert:aa" {
		t.Fatalf("kept: %s", b)
	}
	startFake(t, file, func(string) (revAnswer, string) { select {} })
	if !revoked("cert:aa", "/stolen", "Some Vendor") {
		t.Fatal("forgotten after a restart")
	}
}

func withKey(r Result, k string) Result { r.revKey = k; return r }

// Offline, a failing or a slow check change nothing (never fail closed),
// and are asked about again later; a "cancelled" that comes after the
// time limit still counts.
func TestCouldNotAskChangesNothing(t *testing.T) {
	old := revokeTimeout
	revokeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { revokeTimeout = old })
	late := make(chan struct{})
	startFake(t, filepath.Join(t.TempDir(), "r.json"), func(path string) (revAnswer, string) {
		switch path {
		case "/offline":
			return revUnknown, "offline"
		case "/slow":
			<-late
			return revRevoked, ""
		}
		return revGood, ""
	})
	revoked("cert:off", "/offline", "A")
	revoked("cert:slow", "/slow", "B")
	waitFor(t, "both answers", func() bool {
		rev.mu.Lock()
		defer rev.mu.Unlock()
		return !rev.m["cert:off"].at.IsZero() && !rev.m["cert:slow"].at.IsZero()
	})
	if revoked("cert:off", "/offline", "A") || revoked("cert:slow", "/slow", "B") {
		t.Fatal("couldn't ask, yet taken for cancelled")
	}
	rev.mu.Lock()
	e := rev.m["cert:off"]
	e.at = time.Now().Add(-time.Hour)
	rev.m["cert:off"] = e
	rev.mu.Unlock()
	revoked("cert:off", "/offline", "A")
	rev.mu.Lock()
	queued := rev.m["cert:off"].queued
	rev.mu.Unlock()
	if !queued {
		t.Fatal("not asked again later")
	}
	close(late)
	waitFor(t, "the late answer", func() bool { return revoked("cert:slow", "/slow", "B") })
}

// Off (the command line, the app, a system with no check): nothing is
// ever asked, nothing is cancelled.
func TestNoCheckWhenOff(t *testing.T) {
	rev.mu.Lock()
	on := rev.on
	rev.mu.Unlock()
	if on {
		t.Skip("on in this process")
	}
	if revoked("cert:x", "/x", "X") {
		t.Fatal("cancelled while off")
	}
}
