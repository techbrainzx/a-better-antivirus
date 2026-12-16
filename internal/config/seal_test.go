package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The seal over ABA's settings: what config.json held when ABA last wrote
// it, so a change made by something else (while ABA's folder was open to
// other accounts) is seen, shown, and can be undone.
func testSealer(t *testing.T) sealer {
	t.Helper()
	d := t.TempDir()
	return sealer{config: filepath.Join(d, "config.json"), dir: filepath.Join(d, "seal"), mkdir: func(p string) error { return os.MkdirAll(p, 0o700) }}
}

func settings(t *testing.T, preset string, trusted ...IgnoreRule) []byte {
	t.Helper()
	b, err := json.MarshalIndent(Config{Preset: preset, Ignore: trusted}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// save is ABA writing its settings (SaveConfig: the seal first, then the file).
func (s sealer) save(t *testing.T, b []byte) {
	t.Helper()
	s.before(b)
	if err := os.WriteFile(s.config, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

var (
	firefox = IgnoreRule{Signer: "Mozilla Corporation"}
	sneaky  = IgnoreRule{Path: `C:\Users\sam\AppData\Roaming\Updater\svchost.exe`}
)

func TestSealSameWhenOnlyABAWrote(t *testing.T) {
	s := testSealer(t)
	if st, _ := s.check(true); st != SealUnknown {
		t.Errorf("no settings yet: %s", st)
	}
	s.save(t, settings(t, "balanced", firefox))
	s.save(t, settings(t, "strict", firefox))
	if st, c := s.check(true); st != SealSame || c != nil {
		t.Errorf("only ABA wrote: %s %+v", st, c)
	}
	if _, ok := s.pending(); ok {
		t.Error("a change noted")
	}
}

func TestSealSeesAChangeAndUndoes(t *testing.T) {
	s := testSealer(t)
	before := settings(t, "balanced", firefox)
	s.save(t, before)
	// a program running as the person, while the folder was open: trusts
	// itself, drops a trusted company, turns protection down
	os.WriteFile(s.config, settings(t, "alert", sneaky), 0o600)
	st, c := s.check(true)
	if st != SealChanged || c == nil {
		t.Fatalf("%s %+v", st, c)
	}
	if len(c.TrustedAdded) != 1 || c.TrustedAdded[0].Path != sneaky.Path || c.TrustedAdded[0].ID != sneaky.ID() {
		t.Errorf("added %+v", c.TrustedAdded)
	}
	if len(c.TrustedRemoved) != 1 || c.TrustedRemoved[0].Signer != firefox.Signer {
		t.Errorf("removed %+v", c.TrustedRemoved)
	}
	if len(c.Other) != 1 || c.Other[0] != "preset" {
		t.Errorf("other %v", c.Other)
	}
	if p, ok := s.pending(); !ok || len(p.TrustedAdded) != 1 {
		t.Error("the change isn't kept for the person")
	}
	// ABA writing its settings meanwhile doesn't lose the note (or the settings from before)
	s.save(t, settings(t, "alert", sneaky, firefox))
	if p, ok := s.pending(); !ok || len(p.TrustedAdded) != 1 {
		t.Error("the note was lost")
	}
	c, _ = s.pending()
	if err := s.resolve(c.Review, "undo"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(s.config); string(got) != string(before) {
		t.Errorf("undo left %s", got)
	}
	if st, _ := s.check(true); st != SealSame {
		t.Errorf("after undo: %s", st)
	}
	if _, ok := s.pending(); ok {
		t.Error("still pending after undo")
	}
}

func TestSealKeep(t *testing.T) {
	s := testSealer(t)
	s.save(t, settings(t, "balanced"))
	changed := settings(t, "strict")
	os.WriteFile(s.config, changed, 0o600)
	st, c := s.check(true)
	if st != SealChanged {
		t.Fatalf("%s", st)
	}
	if err := s.resolve(c.Review, "keep"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(s.config); string(got) != string(changed) {
		t.Error("keep changed the settings")
	}
	if st, c := s.check(true); st != SealSame || c != nil {
		t.Errorf("after keep: %s %+v", st, c)
	}
}

// A crash between writing the seal and writing config.json: the file still
// holds what ABA wrote before, which is no change.
func TestSealCrashBetween(t *testing.T) {
	s := testSealer(t)
	old := settings(t, "balanced")
	s.save(t, old)
	s.before(settings(t, "strict")) // (and config.json never written)
	if st, c := s.check(true); st != SealSame || c != nil {
		t.Errorf("%s %+v", st, c)
	}
}

// The same settings written another way (spacing, order) are no change.
func TestSealIgnoresLayout(t *testing.T) {
	s := testSealer(t)
	s.save(t, settings(t, "balanced", firefox))
	var c Config
	json.Unmarshal(settings(t, "balanced", firefox), &c)
	compact, _ := json.Marshal(c)
	os.WriteFile(s.config, compact, 0o600)
	if st, ch := s.check(true); st != SealSame || ch != nil {
		t.Errorf("%s %+v", st, ch)
	}
}

// Settings that can't be read any more: a change, and undo brings them back.
func TestSealUnreadable(t *testing.T) {
	s := testSealer(t)
	good := settings(t, "balanced")
	s.save(t, good)
	os.WriteFile(s.config, []byte("{not json"), 0o600)
	st, c := s.check(true)
	if st != SealChanged || c == nil || !c.Unreadable {
		t.Fatalf("%s %+v", st, c)
	}
	if err := s.resolve(c.Review, "undo"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(s.config); string(got) != string(good) {
		t.Error("not undone")
	}
}

// A seal folder that was itself open to others can't be believed: unknown,
// whatever it says (the person is sent to check the Trusted list).
func TestSealUntrusted(t *testing.T) {
	s := testSealer(t)
	s.save(t, settings(t, "balanced"))
	if st, _ := s.check(false); st != SealUnknown {
		t.Errorf("untrusted seal, same file: %s", st)
	}
	os.WriteFile(s.config, settings(t, "alert", sneaky), 0o600)
	if st, c := s.check(false); st != SealUnknown || c != nil {
		t.Errorf("untrusted seal, changed file: %s %+v", st, c)
	}
	// (a planted changed.json in an untrusted seal isn't believed either)
	if _, ok := s.pending(); ok {
		t.Error("noted from an untrusted seal")
	}
}

func TestSealCompleteReviewAndStaleDecisions(t *testing.T) {
	s := testSealer(t)
	before := settings(t, "balanced")
	s.save(t, before)
	var rules []IgnoreRule
	for i := 0; i < 9; i++ {
		rules = append(rules, IgnoreRule{Path: fmt.Sprintf("program-%d", i), Baits: []string{"documents"}, CommandLine: "PRIVATE"})
	}
	write := func(preset string) {
		b, err := json.Marshal(Config{Preset: preset, Ignore: rules, InstantFreeze: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.config, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("alert")
	_, first := s.check(true)
	if first == nil || len(first.TrustedAdded) != 9 || len(first.Values) != 2 || first.Values[0].Name != "instantFreeze" || first.Values[1].Before != "\"balanced\"" || first.Values[1].Current != "\"alert\"" {
		t.Fatalf("partial review: %+v", first)
	}
	if b, _ := json.Marshal(first); bytes.Contains(b, []byte("PRIVATE")) || !bytes.Contains(b, []byte("documents")) {
		t.Fatal("incorrect disclosure")
	}
	again, ok := s.pending()
	if !ok || !reflect.DeepEqual(first, again) {
		t.Fatal("unstable review across re-open")
	}
	for _, mode := range []string{"keep", "undo"} {
		if err := s.resolve("", mode); err == nil {
			t.Fatal("no review")
		}
	}
	write("strict")
	for _, mode := range []string{"keep", "undo"} {
		if err := s.resolve(first.Review, mode); !errors.Is(err, ErrReviewChanged) {
			t.Fatalf("stale %s: %v", mode, err)
		}
	}
	second, _ := s.pending()
	if second.Review == first.Review || second.Values[1].Current != "\"strict\"" {
		t.Fatal("same-count edit missing")
	}
	rules[8].CommandLine = "CHANGED"
	write("strict")
	if err := s.resolve(second.Review, "keep"); !errors.Is(err, ErrReviewChanged) {
		t.Fatal("masked edit went unnoticed")
	}
	fresh, _ := s.pending()
	if err := s.resolve(fresh.Review, "undo"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(s.config); !bytes.Equal(got, before) {
		t.Fatal("incorrect restore")
	}
}

func TestSealFailedPresetWriteRestoresBaseline(t *testing.T) {
	s := testSealer(t)
	old := settings(t, "balanced", firefox)
	s.save(t, old)
	fail := errors.New("cannot rename")
	err := s.saveConfig(settings(t, "strict", firefox, sneaky), func(string, []byte) error { return fail })
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(s.config)
	sealed, _ := s.read(sealCur)
	if !bytes.Equal(cur, old) || !bytes.Equal(sealed, old) {
		t.Fatal("failed approval became active or recoverable")
	}
	if st, _ := s.check(true); st != SealSame {
		t.Fatal(st)
	}
}

func TestSealSameRuleIDAndDuplicates(t *testing.T) {
	r := firefox
	r.Note = "new"
	c := diffSettings(settings(t, "balanced", firefox), settings(t, "balanced", r, r))
	if len(c.TrustedAdded) != 2 || len(c.TrustedRemoved) != 1 {
		t.Fatal("omitted changes sharing an ID")
	}
}

func TestSealCannotRecordOrReadReview(t *testing.T) {
	s := testSealer(t)
	old := settings(t, "balanced")
	s.save(t, old)
	changed := settings(t, "strict", sneaky)
	if err := os.WriteFile(s.config, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.dir, sealBefore), 0700); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.check(true); st != SealUnknown {
		t.Fatalf("unrecorded change reported as %s", st)
	}
	if err := s.saveConfig(old, writeFileAtomic); err == nil {
		t.Fatal("lost unrecorded settings")
	}
	if got, _ := os.ReadFile(s.config); !bytes.Equal(got, changed) {
		t.Fatal("unexpected rewrite")
	}
}
