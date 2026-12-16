package service

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func TestBackupPeerAttribution(t *testing.T) {
	socket := procinfo.Conn{PID: 11, Proto: "tcp", Remote: "192.0.2.4:22", State: "ESTABLISHED"}
	if id, pending := backupPeer(11, []procinfo.Conn{socket}); id != socket.Remote || pending {
		t.Fatalf("valid peer %q %t", id, pending)
	}
	if id, pending := backupPeer(11, nil); id != "" || !pending {
		t.Fatal("missing early observation")
	}
	for _, bad := range [][]procinfo.Conn{
		{socket, socket}, {{PID: 12, Remote: socket.Remote, State: "established", Proto: "tcp"}},
		{{PID: 11, Remote: "127.0.0.1:22", State: "established", Proto: "tcp"}},
		{{PID: 11, Remote: "192.0.2.4:22", State: "listening", Proto: "tcp"}},
		{{PID: 11, Remote: "192.0.2.4:22", State: "established", Proto: "udp"}},
	} {
		if id, pending := backupPeer(11, bad); id != "" || pending {
			t.Fatalf("ambiguous: %+v", bad)
		}
	}
	w := backupWatches{}
	if !w.first(4, 1) || w.first(4, 1) || !w.first(4, 2) {
		t.Fatal("watch identity")
	}
}

func TestBackupShareIdentity(t *testing.T) {
	const source = "//server/secret-folder"
	share := shareDestination("smb", source, "10.0.0.4")
	if !share.Valid() || share.Kind != config.DestShare || strings.Contains(share.ID, "secret-folder") {
		t.Fatal("unexpected share identity", share)
	}
	for _, d := range []config.BackupDest{
		shareDestination("smb", source, "10.0.0.5"), shareDestination("smb", "//server/another", "10.0.0.4"),
		shareDestination("nfs", source, "10.0.0.4"), shareDestination("smb", source, "server"), shareDestination("smb", "//username@server/file", "10.0.0.4"),
	} {
		if share.Same(d) {
			t.Fatalf("another share matched: %+v", d)
		}
	}
}
