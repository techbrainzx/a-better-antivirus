package people

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A chain of processes, child -> parent, with the account each runs as.
type proc struct {
	parent uint32
	uid    string
}

func walk(t *testing.T, chain map[uint32]proc, from uint32) string {
	t.Helper()
	return outermostPerson(from,
		func(p uint32) uint32 { return chain[p].parent },
		func(p uint32) (string, bool) { c, ok := chain[p]; return c.uid, ok && c.uid != "" },
		func(id string) bool { return id != "0" && id != "" })
}

func TestOutermostPersonIsWhoeverSignedIn(t *testing.T) {
	// A standard user (501) at their terminal: `su admin` (502), then sudo.
	suThenSudo := map[uint32]proc{
		900: {800, "0"},   // aba install (root, from sudo)
		800: {700, "0"},   // sudo
		700: {600, "502"}, // admin's shell
		600: {500, "0"},   // su
		500: {400, "501"}, // the person's shell
		400: {300, "0"},   // login
		300: {1, "501"},   // Terminal
	}
	if got := walk(t, suThenSudo, 900); got != "501" {
		t.Fatalf("su admin + sudo: got %q, want the person who signed in (501)", got)
	}
	// An administrator over SSH: their own login session.
	ssh := map[uint32]proc{
		900: {800, "0"},   // aba
		800: {700, "0"},   // sudo
		700: {600, "502"}, // shell
		600: {500, "502"}, // sshd: admin@ttys001
		500: {1, "0"},     // sshd
	}
	if got := walk(t, ssh, 900); got != "502" {
		t.Fatalf("ssh: got %q, want 502", got)
	}
	// Nobody: started by the system (an installer package, a service).
	if got := walk(t, map[uint32]proc{900: {800, "0"}, 800: {1, "0"}}, 900); got != "" {
		t.Fatalf("system: got %q, want none", got)
	}
	// A loop in a broken process table ends.
	if got := walk(t, map[uint32]proc{900: {800, "0"}, 800: {900, "501"}}, 900); got != "501" {
		t.Fatalf("loop: got %q", got)
	}
}

func TestFillOwnersAndPlanter(t *testing.T) {
	root := t.TempDir()
	alex := config.UserInfo{SID: "S-alex", Name: "alex", Profile: filepath.Join(root, "alex"), Variant: "v1"}
	sam := config.UserInfo{SID: "S-sam", Name: "sam", Profile: filepath.Join(root, "sam")}
	oldPO, oldLU := pathOwner, lookupID
	defer func() { pathOwner, lookupID = oldPO, oldLU }()
	pathOwner = func(p string) string {
		switch {
		case Under(p, alex):
			return alex.SID
		case Under(p, sam):
			return sam.SID
		}
		return ""
	}
	lookupID = func(id string) (config.UserInfo, error) {
		if id == alex.SID {
			return config.UserInfo{SID: alex.SID, Name: "alex", Profile: alex.Profile}, nil
		}
		return sam, nil
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := func(u config.UserInfo, name string) []config.BaitFile {
		return []config.BaitFile{{Path: filepath.Join(u.Profile, "Desktop", name)}}
	}
	// An older ABA, set up for Alex, then run again by Sam: the settings say
	// Sam, the baits are Alex's (and one planted since in Sam's folders).
	st := &config.State{Baits: map[string]*config.BaitState{
		"passwords": {ID: "passwords", Files: f(alex, "passwords.txt"), CreatedAt: t0},
		"wallet":    {ID: "wallet", Files: f(alex, "wallet.dat"), CreatedAt: t0.Add(time.Second)},
		"aws":       {ID: "aws", Files: f(sam, "credentials"), CreatedAt: t0.Add(time.Hour)},
		"gone":      {ID: "gone", Status: "retired", CreatedAt: t0.Add(-time.Hour)},
	}}
	cur := sam
	cur.Variant = "v1" // the install's names, carried over to Sam by the re-run
	if !FillOwners(st, cur) {
		t.Fatal("nothing filled in")
	}
	if st.Baits["passwords"].Owner != alex.SID || st.Baits["wallet"].Owner != alex.SID || st.Baits["aws"].Owner != sam.SID {
		t.Fatalf("owners: %+v %+v %+v", st.Baits["passwords"], st.Baits["wallet"], st.Baits["aws"])
	}
	o := st.OwnerOf(st.Baits["passwords"], cur)
	if o.SID != alex.SID || o.Profile != alex.Profile || o.Variant != "v1" {
		t.Fatalf("Alex's baits are worked on as %+v", o)
	}
	if got := st.OwnerOf(st.Baits["aws"], cur); got.SID != sam.SID {
		t.Fatalf("Sam's bait as %+v", got)
	}
	if got := Planter(st); got != alex.SID {
		t.Fatalf("Planter = %q, want Alex (the oldest bait in place)", got)
	}
	if FillOwners(st, cur) {
		t.Fatal("filled in twice")
	}
	// Owners nobody's bait belongs to any more are forgotten.
	delete(st.Baits, "passwords")
	delete(st.Baits, "wallet")
	st.RecordOwner(cur)
	if _, ok := st.BaitOwners[alex.SID]; ok {
		t.Fatal("Alex still on record with no bait left")
	}
	if _, ok := st.BaitOwners[sam.SID]; !ok {
		t.Fatal("the protected person isn't on record")
	}
}
