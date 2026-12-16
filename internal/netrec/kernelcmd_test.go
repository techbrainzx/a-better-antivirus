package netrec

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

// kernelStart is a classic process start's payload: version 4 has the
// flags; sid false is the 4 zero bytes of no SID.
func kernelStart(ptr int, version uint8, pid uint32, sid bool, short, cmd string) []byte {
	var b []byte
	p := func(n int) { b = append(b, make([]byte, n)...) }
	u32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	p(ptr) // key
	u32(pid)
	u32(4)   // parent
	u32(1)   // session
	u32(259) // exit status
	p(ptr)   // page table base
	if version >= 4 {
		u32(0)
	}
	if sid {
		b = append(b, 0xff)
		p(2*ptr - 1) // TOKEN_USER
		b = append(b, 1, 5, 0, 0, 0, 0, 0, 5)
		for i := range 5 {
			u32(uint32(21 + i))
		}
	} else {
		u32(0)
	}
	b = append(append(b, short...), 0)
	for _, c := range utf16.Encode([]rune(cmd)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return append(b, 0, 0, 0, 0) // (and an empty package name)
}

// A quick tool's command line is in the kernel's own start of it, kept for
// its start report to find after it has ended; only while it's wanted.
func TestKernelStartCommandLine(t *testing.T) {
	old := onStartCmd.Load()
	t.Cleanup(func() { onStartCmd.Store(old) })
	want := true
	SetOnStartCmd(func() bool { return want }, func(uint32, int64, string, string) {})

	k := kernelOn()
	const cmd = `nslookup files.example.internal`
	k.KernelEventV(4, kOpStart, kFlag64, 500, kat(1), kernelStart(8, 4, 900, true, "nslookup.exe", cmd))
	k.KernelEventV(3, kOpStart, kFlag32, 500, kat(2), kernelStart(4, 3, 901, false, "ping.exe", "ping -n 1 x.y"))
	k.KernelEventV(4, kOpStart, kFlag64, 500, kat(3), kernelStart(8, 4, 902, false, "a.exe", ""))
	k.KernelEventV(2, kOpStart, kFlag64, 500, kat(4), kernelStart(8, 4, 903, false, "old.exe", "old"))
	if got := k.CommandLineAt(900, kat(1)); got != cmd {
		t.Errorf("64-bit, version 4, with a SID: %q", got)
	}
	if got := k.CommandLineAt(901, kat(1.5)); got != "ping -n 1 x.y" {
		t.Errorf("32-bit, version 3, no SID: %q", got)
	}
	for _, pid := range []uint32{902, 903} {
		if got := k.CommandLineAt(pid, kat(1)); got != "" {
			t.Errorf("pid %d: %q", pid, got)
		}
	}
	// Written a moment before the start report's time (the two read the
	// clock apart): still this one.
	if got := k.CommandLineAt(900, kat(1).Add(10*time.Millisecond)); got != cmd {
		t.Errorf("a moment before: %q", got)
	}
	// Looked for again at about 1 s and 3 s.
	if len(kernelCmdRetries) < 2 || kernelCmdRetries[len(kernelCmdRetries)-1] < 3*time.Second || prevRetry(1) != kernelCmdRetries[0] {
		t.Errorf("retries %v", kernelCmdRetries)
	}
	// Another start of the same number, much later or before: not this one.
	if got := k.CommandLineAt(900, kat(1).Add(time.Minute)); got != "" {
		t.Errorf("a later process with its number: %q", got)
	}
	// Its maker is still the kernel's word.
	if m, ok := k.MakerOf(900, kat(1)); !ok || m != 500 {
		t.Errorf("maker %d %v", m, ok)
	}
	// Not wanted: not kept.
	want = false
	k.KernelEventV(4, kOpStart, kFlag64, 500, kat(5), kernelStart(8, 4, 904, true, "nslookup.exe", cmd))
	if got := k.CommandLineAt(904, kat(5)); got != "" {
		t.Errorf("kept while not wanted: %q", got)
	}
	// Broken payloads never panic.
	full := kernelStart(8, 4, 905, true, "x.exe", cmd)
	for n := range len(full) {
		kernelStartCmd(4, 8, full[:n])
	}
}
