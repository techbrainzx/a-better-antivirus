package alerts

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExactReviewUsesOnlyTheRequestedAlert(t *testing.T) {
	const id = "20261213-102030-abcd"
	for _, bad := range []string{"", "abcd", id[:len(id)-1], "../" + id, id + ".json", id + "\n"} {
		if _, err := LoadExact(bad); err == nil {
			t.Fatalf("accepted invalid ID %q", bad)
		}
	}
	path := filepath.Join(t.TempDir(), id+".json")
	if _, err := readExact(path, id); err == nil {
		t.Fatal("accepted missing alert")
	}
	if err := os.WriteFile(path, []byte(`{"id":"`+id+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if a, err := readExact(path, id); err != nil || a.ID != id {
		t.Fatalf("failed to read exact alert: %v", err)
	}
	if _, err := readExact(path, id+"0"); err == nil {
		t.Fatal("accepted a different record")
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err == nil {
		if _, err := readExact(link, id); err == nil {
			t.Fatal("accepted link to an alert")
		}
	}
}
