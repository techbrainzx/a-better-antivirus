package firstseen

import (
	"testing"
	"time"
)

func TestLastUsePersistsBetweenChecks(t *testing.T) {
	s, f := newFake(t)
	f.now = time.Unix(1700000000, 0)
	s.began = f.now
	path := abs("tool")
	f.marks[path] = "a"
	s.Ran(path)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	for _, run := range []func(){func() { s.Ran(path) }, func() { f.marks[path] = ""; s.Unsigned(path) }} {
		f.now = f.now.Add(time.Minute)
		run()
		if err := s.Save(); err != nil {
			t.Fatal(err)
		}
		if got := Open(s.file).m[key(path)]; got == nil || got.Last != f.now.Unix() {
			t.Errorf("last use lost: %+v, want %v", got, f.now.Unix())
		}
	}
}
