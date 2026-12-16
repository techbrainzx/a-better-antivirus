package alerts

import (
	"testing"
	"time"
)

// Test, beta.19, alert 3867: "What ABA was watching" said both "not here your Windows Credential Manager" and
// "watched your Windows Credential Manager" (its two folders, one name). One truth per name. In a time zone
// that isn't UTC, as the test's guest was.
func TestWatchedByName(t *testing.T) {
	was := time.Local
	time.Local = time.FixedZone("guest", -7*3600)
	defer func() { time.Local = was }()
	t0 := time.Date(2026, 12, 10, 10, 14, 0, 0, time.Local)
	cm := "your Windows Credential Manager"
	for _, c := range []struct {
		name string
		in   []StoreWatch
		want StoreWatch
	}{
		{"one folder not here, the other watched (the lab's)",
			[]StoreWatch{{Store: "credman-local", Name: cm, Absent: true}, {Store: "credman-roaming", Name: cm, Watched: true, Since: t0}},
			StoreWatch{Store: "credman-roaming", Name: cm, Watched: true, Since: t0}},
		{"watched, then not here",
			[]StoreWatch{{Store: "credman-roaming", Name: cm, Watched: true, Since: t0}, {Store: "credman-local", Name: cm, Absent: true}},
			StoreWatch{Store: "credman-roaming", Name: cm, Watched: true, Since: t0}},
		{"both not here",
			[]StoreWatch{{Store: "a", Name: cm, Absent: true}, {Store: "b", Name: cm, Absent: true}},
			StoreWatch{Store: "a", Name: cm, Absent: true}},
		{"both watched: since the later",
			[]StoreWatch{{Store: "a", Name: cm, Watched: true, Since: t0}, {Store: "b", Name: cm, Watched: true, Since: t0.Add(time.Hour)}},
			StoreWatch{Store: "a", Name: cm, Watched: true, Since: t0.Add(time.Hour)}},
		{"one watched, one there and not seen: not seen",
			[]StoreWatch{{Store: "a", Name: cm, Watched: true, Since: t0}, {Store: "b", Name: cm, Why: "the watch started after it"}},
			StoreWatch{Store: "a", Name: cm, Why: "the watch started after it"}},
	} {
		got := WatchedByName(c.in)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	// other names stay as they are, in order
	got := WatchedByName([]StoreWatch{{Name: "your Chrome", Watched: true}, {Name: cm, Absent: true}, {Name: "your Edge", Absent: true}, {Name: cm, Watched: true}})
	if len(got) != 3 || got[0].Name != "your Chrome" || got[1].Name != cm || !got[1].Watched || got[2].Name != "your Edge" {
		t.Errorf("got %+v", got)
	}
}
