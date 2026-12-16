package watchdog

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// A task switched off (schtasks /Change /DISABLE) counts as taken away; a
// trigger of its own switched off doesn't.
func TestTaskSwitchedOff(t *testing.T) {
	on := `<Task><Triggers><TimeTrigger><Enabled>false</Enabled></TimeTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>`
	off := `<Task><Triggers><TimeTrigger><Enabled>true</Enabled></TimeTrigger></Triggers><Settings><Hidden>false</Hidden><Enabled>false</Enabled></Settings></Task>`
	if taskSwitchedOff(on) || !taskSwitchedOff(off) || taskSwitchedOff("") {
		t.Fatal("taskSwitchedOff")
	}
}

// notifyRecord is one FILE_NOTIFY_INFORMATION record for name.
func notifyRecord(name string, last bool) []byte {
	u := utf16.Encode([]rune(name))
	b := make([]byte, 12+2*len(u))
	size := len(b)
	if size%4 != 0 {
		size += 4 - size%4
	}
	b = append(b, make([]byte, size-len(b))...)
	if !last {
		binary.LittleEndian.PutUint32(b[0:], uint32(size))
	}
	binary.LittleEndian.PutUint32(b[4:], 2) // removed
	binary.LittleEndian.PutUint32(b[8:], uint32(2*len(u)))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[12+2*i:], c)
	}
	return b
}

// Only changes to ABA's two tasks wake the look; the rest of the folder's
// goings-on don't.
func TestWatchHearsOnlyABAsTasks(t *testing.T) {
	other := append(notifyRecord(`Microsoft\Windows\UpdateOrchestrator\Schedule Scan`, false), notifyRecord("OneDrive Reporting Task", true)...)
	if ours(other) {
		t.Fatal("another task woke the look")
	}
	mine := append(notifyRecord("OneDrive Reporting Task", false), notifyRecord(StopCheckName, true)...)
	if !ours(mine) {
		t.Fatal("the stop check deleted, not heard")
	}
	if !ours(notifyRecord("file access monitor CHECK", true)) {
		t.Fatal("names are case-blind on Windows")
	}
	if ours([]byte{1, 2, 3}) {
		t.Fatal("a short buffer")
	}
}
