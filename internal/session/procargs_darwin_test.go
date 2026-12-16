package session

import (
	"encoding/binary"
	"reflect"
	"testing"
)

func TestProcArgs(t *testing.T) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, 2)
	b = append(b, "/Applications/ABA.app/Contents/MacOS/aba-app\x00\x00\x00\x00/Applications/ABA.app/Contents/MacOS/aba-app\x00--tray\x00HOME=/Users/a\x00"...)
	path, args := procArgs(b)
	if path != "/Applications/ABA.app/Contents/MacOS/aba-app" || !reflect.DeepEqual(args, []string{"--tray"}) {
		t.Fatalf("procArgs = %q %q", path, args)
	}
	if _, args := procArgs(b[:4+len("/Applications/ABA.app/Contents/MacOS/aba-app")+1]); len(args) != 0 {
		t.Fatalf("no argv: %q", args)
	}
}
