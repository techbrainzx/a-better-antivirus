package install

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestChoosePerson(t *testing.T) {
	root := t.TempDir()
	alex := config.UserInfo{SID: "S-1-5-21-1-1001", Name: `PC\alex`, Profile: filepath.Join(root, "alex"), Variant: "abc", Names: map[string]string{"x": "y"}}
	sam := config.UserInfo{SID: "S-1-5-21-1-1002", Name: `PC\sam`, Profile: filepath.Join(root, "sam")}
	kid := config.UserInfo{SID: "S-1-5-21-1-1003", Name: `PC\kid`, Profile: filepath.Join(root, "kid")}
	exists := func(string) bool { return true }
	lookup := func(id string) (config.UserInfo, error) {
		for _, u := range []config.UserInfo{alex, sam, kid} {
			if u.SID == id {
				return u, nil
			}
		}
		return config.UserInfo{}, errors.New("no such account")
	}
	baitOf := func(u config.UserInfo) *config.State {
		return &config.State{Baits: map[string]*config.BaitState{
			"passwords": {ID: "passwords", Owner: u.SID, CreatedAt: time.Now(),
				Files: []config.BaitFile{{Path: filepath.Join(u.Profile, "Desktop", "passwords.txt")}}},
		}}
	}

	// First install: the person at the PC.
	ch, err := choosePerson(kid, nil, nil, config.NewState(), false, exists, lookup)
	if err != nil || ch.User.SID != kid.SID || ch.Switched || ch.Note != "" {
		t.Fatalf("first install: %+v %v", ch, err)
	}

	// The same person again: their folders as they are now.
	fresh := alex
	fresh.Desktop = filepath.Join(root, "alex", "OneDrive", "Desktop")
	ch, err = choosePerson(fresh, nil, &config.Config{User: alex}, baitOf(alex), false, exists, lookup)
	if err != nil || ch.User.Desktop != fresh.Desktop || ch.Switched {
		t.Fatalf("same person: %+v %v", ch, err)
	}

	// Another administrator runs Setup again: Alex stays protected, with the
	// folders and bait names on record.
	ch, err = choosePerson(sam, nil, &config.Config{User: alex}, baitOf(alex), false, exists, lookup)
	if err != nil || ch.User.SID != alex.SID || ch.Switched || ch.User.Variant != "abc" {
		t.Fatalf("re-run by Sam: %+v %v", ch, err)
	}
	if !strings.Contains(ch.Note, "keeps protecting "+alex.Name) || !strings.Contains(ch.Note, sam.Name) {
		t.Fatalf("note: %q", ch.Note)
	}

	// An older version's re-run switched the settings to Sam; the baits are
	// still Alex's: Alex is the one ABA protects.
	st := baitOf(alex)
	st.BaitOwners = map[string]config.UserInfo{alex.SID: alex}
	wrong := sam
	wrong.Variant = alex.Variant
	ch, err = choosePerson(sam, nil, &config.Config{User: wrong}, st, false, exists, lookup)
	if err != nil || ch.User.SID != alex.SID || ch.Switched {
		t.Fatalf("switched by an old re-run: %+v %v", ch, err)
	}
	// ... also when nothing recorded Alex's folders: looked up, with the
	// install's bait names.
	ch, err = choosePerson(sam, nil, &config.Config{User: wrong}, baitOf(alex), false, exists, lookup)
	if err != nil || ch.User.SID != alex.SID || ch.User.Profile != alex.Profile || ch.User.Variant != "abc" {
		t.Fatalf("switched by an old re-run, no record: %+v %v", ch, err)
	}

	// Named outright: protection moves.
	ch, err = choosePerson(kid, nil, &config.Config{User: alex}, baitOf(alex), true, exists, lookup)
	if err != nil || ch.User.SID != kid.SID || !ch.Switched {
		t.Fatalf("ABA_USER: %+v %v", ch, err)
	}

	// The protected account is gone: the person at the PC.
	gone := func(id string) bool { return id != alex.SID }
	ch, err = choosePerson(kid, nil, &config.Config{User: alex}, baitOf(alex), false, gone, lookup)
	if err != nil || ch.User.SID != kid.SID || !ch.Switched {
		t.Fatalf("gone: %+v %v", ch, err)
	}

	// Protection was moved to kid on purpose, and some of Alex's baits are
	// still in Alex's folders (a file of Alex's made a bait, or one that
	// couldn't be moved yet): a re-run by Sam keeps kid, not the oldest
	// bait's owner.
	st = baitOf(alex)
	st.Protected = kid.SID
	ch, err = choosePerson(sam, nil, &config.Config{User: kid}, st, false, exists, lookup)
	if err != nil || ch.User.SID != kid.SID || ch.Switched {
		t.Fatalf("switch, then a re-run: %+v %v", ch, err)
	}
	// ... and kid again at the PC: kid, with no note.
	ch, err = choosePerson(kid, nil, &config.Config{User: kid}, st, false, exists, lookup)
	if err != nil || ch.User.SID != kid.SID || ch.Note != "" {
		t.Fatalf("switch, then kid: %+v %v", ch, err)
	}

	// Can't tell who's at the PC: whom ABA protects is still known.
	ch, err = choosePerson(config.UserInfo{}, errors.New("nobody"), &config.Config{User: alex}, baitOf(alex), false, exists, lookup)
	if err != nil || ch.User.SID != alex.SID {
		t.Fatalf("no person found: %+v %v", ch, err)
	}
	if _, err := choosePerson(config.UserInfo{}, errors.New("nobody"), nil, config.NewState(), false, exists, lookup); err == nil {
		t.Fatal("first install with nobody found: no error")
	}
}
