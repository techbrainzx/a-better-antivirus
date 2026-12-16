package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// SealDir is the seal's folder.
func SealDir() string { return filepath.Join(paths.DataDir(), "seal") }

const (
	sealCur     = "config.json"
	sealPrev    = "config.prev.json"
	sealChanged = "changed.json"
	sealBefore  = "config.before.json"
)

// SettingsChange is what changed in the settings without ABA (changed.json).
type SettingsChange struct {
	At     time.Time      `json:"at"`
	Review string         `json:"review,omitempty"` // exact before and current files, including masked values
	Values []SettingValue `json:"values,omitempty"`
	// TrustedAdded and TrustedRemoved: programs added to or taken off the
	// Trusted list (what the rule names).
	TrustedAdded   []TrustedLine `json:"trustedAdded,omitempty"`
	TrustedRemoved []TrustedLine `json:"trustedRemoved,omitempty"`
	// Other: the names of the other settings that changed.
	Other []string `json:"other,omitempty"`
	// Unreadable: config.json can't be read as settings any more.
	Unreadable bool `json:"unreadable,omitempty"`
}

type SettingValue struct {
	Name    string `json:"name"`
	Before  string `json:"before"`
	Current string `json:"current"`
}

// TrustedLine is one Trusted list entry, for the person.
type TrustedLine struct {
	Scope  string `json:"scope,omitempty"`
	ID     string `json:"id"`
	Path   string `json:"path,omitempty"`
	Signer string `json:"signer,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Empty: nothing that matters changed (the same settings, written another way).
func (c *SettingsChange) Empty() bool {
	return c == nil || !c.Unreadable && len(c.TrustedAdded)+len(c.TrustedRemoved)+len(c.Other) == 0
}

// SealState is what the seal says about config.json now.
type SealState string

const (
	SealSame    SealState = "same"    // as ABA wrote it
	SealChanged SealState = "changed" // written by something else (see SettingsChange)
	SealUnknown SealState = "unknown" // no seal yet, or one that can't be trusted
)

// sealer is the seal over one config file and one seal folder (the tests
// give it their own).
type sealer struct {
	config, dir string
	mkdir       func(string) error // makes the seal folder administrators' only
}

func defaultSealer() sealer {
	return sealer{config: paths.ConfigFile(), dir: SealDir(), mkdir: makeSealDir}
}

func digest(b []byte) [32]byte { return sha256.Sum256(b) }

func (s sealer) read(name string) ([]byte, bool) {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	return b, err == nil
}

// before writes b (what config.json is about to be) into the seal, first
// noting a change made without ABA, if there's one.
func (s sealer) before(b []byte) error {
	if err := s.mkdir(s.dir); err != nil {
		return err
	}
	if cur, err := os.ReadFile(s.config); err == nil {
		if st, old := s.state(cur); st == SealChanged {
			change := s.note(cur)
			if change == nil && !diffSettings(old, cur).Empty() || change != nil && change.Review == "" {
				return errors.New("could not preserve the unexpected settings change")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if old, ok := s.read(sealCur); ok && !bytes.Equal(old, b) {
		if err := writeFileAtomic(filepath.Join(s.dir, sealPrev), old); err != nil {
			return err
		}
	}
	return writeFileAtomic(filepath.Join(s.dir, sealCur), b)
}

// A rejected write must never become the baseline for a future Undo.
func (s sealer) saveConfig(b []byte, write func(string, []byte) error) error {
	old, err := os.ReadFile(filepath.Join(s.dir, sealCur))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := s.before(b); err != nil {
		return err
	}
	if err := write(s.config, b); err != nil {
		path := filepath.Join(s.dir, sealCur)
		if old == nil {
			return errors.Join(err, os.Remove(path))
		}
		return errors.Join(err, writeFileAtomic(path, old))
	}
	// Once committed, accepting the previous bytes would hide a later rollback.
	os.Remove(filepath.Join(s.dir, sealPrev))
	return nil
}

// state: config.json (cur) against the seal.
func (s sealer) state(cur []byte) (SealState, []byte) {
	sealed, ok := s.read(sealCur)
	if !ok {
		return SealUnknown, nil
	}
	if digest(sealed) == digest(cur) {
		return SealSame, nil
	}
	if prev, ok := s.read(sealPrev); ok && digest(prev) == digest(cur) {
		// (written into the seal, then config.json wasn't: a crash between)
		return SealSame, nil
	}
	return SealChanged, sealed
}

// note keeps what changed (changed.json) and the settings from before
// (config.before.json), unless a change is already waiting for the person.
func (s sealer) note(cur []byte) *SettingsChange {
	if c, ok := s.pending(); ok {
		return c
	}
	sealed, ok := s.read(sealCur)
	if !ok {
		return nil
	}
	c := diffSettings(sealed, cur)
	c.At = time.Now().UTC()
	if c.Empty() {
		return nil
	}
	if writeFileAtomic(filepath.Join(s.dir, sealBefore), sealed) != nil {
		return nil
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if writeFileAtomic(filepath.Join(s.dir, sealChanged), b) != nil {
		return nil
	}
	return c
}

// The marker records when review started. Undo restores the entire earlier
// file, so always show the complete difference from that file to today's.
func (s sealer) preview() (*SettingsChange, []byte, []byte, error) {
	marker, err := os.ReadFile(filepath.Join(s.dir, sealChanged))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, nil
	}
	var saved SettingsChange
	if err != nil || json.Unmarshal(marker, &saved) != nil {
		return nil, nil, nil, errors.New("could not read the settings change")
	}
	before, ok := s.read(sealBefore)
	cur, err := os.ReadFile(s.config)
	if !ok || err != nil {
		return nil, nil, nil, errors.New("could not compare the settings")
	}
	c := diffSettings(before, cur)
	c.At = saved.At
	return c, before, cur, nil
}

func (s sealer) pending() (*SettingsChange, bool) {
	c, _, _, err := s.preview()
	if err != nil {
		return &SettingsChange{Unreadable: true}, true
	}
	return c, c != nil
}

func (s sealer) check(trusted bool) (SealState, *SettingsChange) {
	if !trusted {
		return SealUnknown, nil
	}
	if c, ok := s.pending(); ok {
		if c.Review == "" {
			return SealUnknown, nil
		}
		if !c.Empty() {
			return SealChanged, c
		}
	}
	cur, err := os.ReadFile(s.config)
	if err != nil {
		return SealUnknown, nil
	}
	st, old := s.state(cur)
	if st == SealUnknown {
		return SealUnknown, nil
	}
	if st == SealSame {
		return SealSame, nil
	}
	c := s.note(cur)
	if c.Empty() {
		if !diffSettings(old, cur).Empty() {
			return SealUnknown, nil
		}
		return SealSame, nil
	}
	return SealChanged, c
}

var ErrReviewChanged = errors.New("review the current settings changes again before deciding")

func (s sealer) resolve(review, decision string) error {
	c, before, cur, err := s.preview()
	if err != nil {
		return err
	}
	if c.Empty() || review == "" || c.Review != review {
		return ErrReviewChanged
	}
	switch decision {
	case "undo":
		if err := s.saveConfig(before, writeFileAtomic); err != nil {
			return err
		}
	case "keep":
		if c.Unreadable {
			return errors.New("cannot keep unreadable settings")
		}
		// Seal exactly what was inspected, never a second read.
		if err := writeFileAtomic(filepath.Join(s.dir, sealCur), cur); err != nil {
			return err
		}
		os.Remove(filepath.Join(s.dir, sealPrev))
	default:
		return ErrReviewChanged
	}
	if err := os.Remove(filepath.Join(s.dir, sealChanged)); err != nil {
		return err
	}
	os.Remove(filepath.Join(s.dir, sealBefore))
	return nil
}

// Never send free-form command lines or extension data to the page.
// Fingerprints distinguish changes to protected values without disclosing them.
func maskedValue(b []byte) string { return fmt.Sprintf("••• #%x", digest(b)) }

func reviewValue(name string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return "—"
	}
	typ := reflect.TypeOf(Config{})
	for i := 0; i < typ.NumField(); i++ {
		key, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if key == name && key != "extra" && key != "-" && key != "" {
			var buf bytes.Buffer
			if json.Compact(&buf, raw) == nil {
				return buf.String()
			}
		}
	}
	return maskedValue(raw)
}

// ReviewRule describes a grant without revealing commands or free-form notes.
func ReviewRule(r IgnoreRule) string {
	for _, value := range []*string{&r.CommandLine, &r.StarterCommand, &r.Note} {
		if *value != "" {
			*value = maskedValue([]byte(*value))
		}
	}
	b, _ := json.Marshal(r)
	return string(b)
}

// diffSettings is what changed from a to b (two config.json's).
func diffSettings(a, b []byte) *SettingsChange {
	c := &SettingsChange{}
	pair := [2][32]byte{digest(a), digest(b)}
	c.Review = fmt.Sprintf("%x", digest(append(pair[0][:], pair[1][:]...)))
	var ca, cb Config
	if json.Unmarshal(a, &ca) != nil || bytes.Equal(bytes.TrimSpace(a), []byte("null")) {
		c.Unreadable = true
		c.Review = ""
		return c
	}
	if json.Unmarshal(b, &cb) != nil || bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		c.Unreadable = true
		return c
	}
	// Compare complete records as a multiset. Rule IDs deliberately ignore
	// notes and some spelling differences, and duplicates are possible.
	changes := func(left, right []IgnoreRule) []TrustedLine {
		counts := map[string]int{}
		for _, r := range right {
			counts[ReviewRule(r)]++
		}
		var lines []TrustedLine
		for _, r := range left {
			scope := ReviewRule(r)
			if counts[scope] > 0 {
				counts[scope]--
				continue
			}
			lines = append(lines, TrustedLine{ID: r.ID(), Path: r.Path, Signer: r.Signer, SHA256: r.SHA256, Scope: scope})
		}
		sort.Slice(lines, func(i, j int) bool {
			if lines[i].ID == lines[j].ID {
				return lines[i].Scope < lines[j].Scope
			}
			return lines[i].ID < lines[j].ID
		})
		return lines
	}
	c.TrustedAdded = changes(cb.Ignore, ca.Ignore)
	c.TrustedRemoved = changes(ca.Ignore, cb.Ignore)
	// The other settings: compared field by field as JSON.
	var ra, rb map[string]json.RawMessage
	json.Unmarshal(a, &ra)
	json.Unmarshal(b, &rb)
	seen := map[string]bool{"ignore": true}
	for _, m := range []map[string]json.RawMessage{ra, rb} {
		for k := range m {
			if seen[k] {
				continue
			}
			seen[k] = true
			if !jsonEqual(ra[k], rb[k]) {
				c.Other = append(c.Other, k)
			}
		}
	}
	sort.Strings(c.Other)
	for _, name := range c.Other {
		c.Values = append(c.Values, SettingValue{Name: name, Before: reviewValue(name, ra[name]), Current: reviewValue(name, rb[name])})
	}
	return c
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	decode := func(b []byte, v *any) error {
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		return d.Decode(v)
	}
	if decode(a, &x) != nil || decode(b, &y) != nil {
		return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b))
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// CheckSettings says whether config.json is as ABA wrote it. sealTrusted:
// the seal folder wasn't open to anyone else (false: Unknown, whatever is
// there). A change is kept for the person (PendingSettingsChange).
func CheckSettings(sealTrusted bool) (SealState, *SettingsChange) {
	if !sealTrusted {
		return SealUnknown, nil
	}
	unlock, err := lockConfig()
	if err != nil {
		return SealUnknown, nil
	}
	defer unlock()
	return defaultSealer().check(true)
}

// PendingSettingsChange is a change made without ABA that the person hasn't
// answered yet (nil: none).
func PendingSettingsChange() *SettingsChange {
	c, ok := defaultSealer().pending()
	if !ok {
		return nil
	}
	return c
}

// ResolveSettingsChange only accepts a decision about the exact preview.
func ResolveSettingsChange(review, decision string) error {
	unlock, err := lockConfig()
	if err != nil {
		return err
	}
	defer unlock()
	return defaultSealer().resolve(review, decision)
}
