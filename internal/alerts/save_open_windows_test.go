package alerts

import (
	"os"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestSaveWaitsForAReader(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	a := &Alert{ID: "20261210-012624-6cdd", Time: time.Now(), Kind: KindRead, Tier: config.TierCritical, Status: "open"}
	if err := Save(a); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file(a.ID)) // Go opens without FILE_SHARE_DELETE, like most readers
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(200 * time.Millisecond); f.Close() }()
	a.Title = "after saving the result"
	if err := Save(a); err != nil {
		t.Fatalf("save while a reader had the alert open: %v", err)
	}
	got, err := Load(a.ID)
	if err != nil || got.Title != "after saving the result" {
		t.Fatalf("the update was lost: %v %+v", err, got)
	}
	if _, err := os.Stat(file(a.ID) + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("the temporary file was left: %v", err)
	}
}
