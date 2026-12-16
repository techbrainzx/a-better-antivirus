package alerts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryArchiveExactBoundary(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	write := func(id string, offset time.Duration) {
		b, err := json.Marshal(Alert{ID: id, Time: at.Add(offset)})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// All 501 in the same second. Two tied, every other suffix in the
	// reverse of time order. A page cut by name or JS milliseconds loses rows.
	var ids []string
	for i := Window; i >= 0; i-- {
		id := fmt.Sprintf("20261213-120000-%04x", i)
		write(id, time.Duration(max(0, Window-1-i)))
		ids = append(ids, id)
	}
	full, err := archiveAt(dir, ids[1:], "", Window)
	if err != nil || len(full.Items) != Window || !full.Older.IsZero() {
		t.Fatalf("full page: %v, %v", full, err)
	}
	first, err := archiveAt(dir, ids, "", Window)
	if err != nil || len(first.Items) != Window || !first.Older.Equal(at) || first.Incomplete {
		t.Fatalf("first: %v, %v", first, err)
	}
	if ctx := first.nearby(dir, ids); len(ctx) != 1 || ctx[0].ID != ids[1] {
		t.Fatalf("wrong same-second context: %v", ctx)
	}
	cursor := first.Items[Window-1].ID
	if cursor != ids[0] {
		t.Fatalf("lost stable order at tie: %q", cursor)
	}
	newID := "20261213-120001-3333"
	write(newID, time.Second)
	ids = append([]string{newID}, ids...)
	second, err := archiveAt(dir, ids, cursor, Window)
	if err != nil || len(second.Items) != 1 || second.Items[0].ID != ids[2] || !second.Newer.Equal(at) || !second.Older.IsZero() {
		t.Fatalf("second: %v, %v", second, err)
	}
	for _, target := range []string{cursor, second.Items[0].ID} {
		ctx, err := historyContextAt(dir, ids, target)
		if err != nil || len(ctx) != len(ids) {
			t.Fatalf("lost cross-page group for %s: %d of %d, %v", target, len(ctx), len(ids), err)
		}
	}
	if _, err := historyContextAt(dir, ids, "20261213-120000-ffff"); err == nil {
		t.Fatal("missing report silently substituted")
	}
	if _, err := archiveAt(dir, ids, "20261213-120000-ffff", Window); err == nil {
		t.Fatal("missing cursor silently substituted")
	}
}

func TestHistoryArchiveIncomplete(t *testing.T) {
	dir := t.TempDir()
	p, err := archiveAt(dir, []string{"20261213-120000-ffff"}, "", Window)
	if err != nil || !p.Incomplete || len(p.Items) != 0 {
		t.Fatalf("read failure looked complete: %+v %v", p, err)
	}
}
