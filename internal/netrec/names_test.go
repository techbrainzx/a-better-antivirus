package netrec

import (
	"strings"
	"testing"
	"time"
)

func TestOnName(t *testing.T) {
	defer SetOnName(nil, nil)
	var got []string
	SetOnName(func(n string) bool { return strings.HasSuffix(n, ".internal") }, func(_ time.Time, pid uint32, n string) {
		got = append(got, n)
	})
	tellName(time.Now(), 7, "nas.marsh-k7q2.internal")
	tellName(time.Now(), 7, "example.com")
	tellName(time.Now(), 0, "vpn.marsh-k7q2.internal") // (no program: nothing to judge)
	if len(got) != 1 || got[0] != "nas.marsh-k7q2.internal" {
		t.Fatalf("told %v", got)
	}
	SetOnName(nil, nil)
	tellName(time.Now(), 7, "nas.marsh-k7q2.internal")
	if len(got) != 1 {
		t.Fatalf("told after it was switched off: %v", got)
	}
}
