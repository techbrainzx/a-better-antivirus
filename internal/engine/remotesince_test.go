package engine

import (
	"testing"
	"time"
)

// A session's start is when its connection was first seen (Since), not
// the later look that confirmed someone signed in; one without it starts
// at the look, as before.
func TestRemoteSessionStartsAtItsConnection(t *testing.T) {
	e, _, _ := remoteEngine(t, false)
	now := time.Now()
	conn := now.Add(-9 * time.Second)
	e.NoteRemote([]RemoteSession{{Tool: "sshd", Kind: "ssh", From: "203.0.113.9", Hosted: true, Since: conn},
		{Tool: "AnyDesk", Kind: "remote", From: "198.51.100.4"}}, now)
	e.mu.Lock()
	defer e.mu.Unlock()
	if got := e.remote.since["sshd"]; !got.Equal(conn) {
		t.Errorf("ssh session starts %v, want its connection's %v", got, conn)
	}
	if got := e.remote.since["anydesk"]; !got.Equal(now) {
		t.Errorf("no Since: starts %v, want the look's %v", got, now)
	}
}
