package procinfo

import (
	"os"
	"testing"
	"time"
)

// The create time of this very process, turned into a time, is a moment
// ago: not decades off (a Linux catch once said "820,045 h").
func TestCreateTimeAt(t *testing.T) {
	ct, err := CreateTime(uint32(os.Getpid()))
	if err != nil {
		t.Skip(err)
	}
	at := CreateTimeAt(ct)
	if d := time.Since(at); at.IsZero() || d < -2*time.Second || d > time.Hour {
		t.Fatalf("CreateTimeAt(%d) = %v (%v ago)", ct, at, d)
	}
	if !CreateTimeAt(0).IsZero() {
		t.Fatal("0 should be no time")
	}
}
