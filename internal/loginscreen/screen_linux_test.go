package loginscreen

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestParseController(t *testing.T) {
	if got := ParseController("UID=1000\nTYPE=wayland\nCONTROLLER=:1.45\nDEVICES=13:64 226:0\n"); got != ":1.45" {
		t.Errorf("got %q", got)
	}
	for _, s := range []string{"UID=1000\n", "CONTROLLER=org.evil\n", "CONTROLLER=:1.45 x\n", "CONTROLLER=\n"} {
		if got := ParseController(s); got != "" {
			t.Errorf("%q: got %q", s, got)
		}
	}
}

// DBUS_SYSTEM_BUS_ADDRESS is never followed.
func TestSystemBusIgnoresTheEnvironment(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "bus")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			got <- struct{}{}
			c.Close()
		}
	}()
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+sock)
	if conn, err := SystemBus(context.Background()); err == nil {
		conn.Close()
	}
	select {
	case <-got:
		t.Fatal("followed DBUS_SYSTEM_BUS_ADDRESS to a bus of someone's own")
	case <-time.After(300 * time.Millisecond):
	}
}

// GNOME on Xorg's session file, as the Linux test computer read it on
// 2026-12-14 (TestGNOMEOnXorg has the rest).
func TestParseControllerGNOMEOnXorg(t *testing.T) {
	if got := ParseController("UID=1000\nTYPE=x11\nSERVICE=gdm-autologin\nCONTROLLER=:1.51\n"); got != ":1.51" {
		t.Fatalf("controller %q", got)
	}
}
