package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// aba allow list shows an interpreter with its script and what it may
// read; remove takes the numbered one back and keeps the rest.
func TestAllowListAndTakeBack(t *testing.T) {
	st := &config.State{}
	st.NoteBudgetAlways(config.BudgetAlways{Lineage: "terminal:501", Image: "/usr/bin/python3", Prog: "/usr/bin/python3\x00/Users/a/one.py",
		Read: []string{"your Chrome", "your Brave"}, Units: []string{"store:chrome", "store:brave"}, At: time.Now()})
	st.NoteBudgetAlways(config.BudgetAlways{Lineage: "terminal:501", Image: "/usr/bin/rsync", Units: []string{"store:a"}, At: time.Now()})
	if w := allowWords(st.BudgetAlways[0]); w != "/usr/bin/python3 running /Users/a/one.py" {
		t.Errorf("words: %q", w)
	}
	if w := allowWhat(st.BudgetAlways[0]); !strings.HasPrefix(w, "may read your Chrome, your Brave") {
		t.Errorf("what: %q", w)
	}
	if allowWords(st.BudgetAlways[1]) != "/usr/bin/rsync" || !strings.HasPrefix(allowWhat(st.BudgetAlways[1]), "may read 1 stores") {
		t.Errorf("older record: %q %q", allowWords(st.BudgetAlways[1]), allowWhat(st.BudgetAlways[1]))
	}
	if _, ok := st.TakeBackAlways(3); ok {
		t.Errorf("took back a number that isn't there")
	}
	gone, ok := st.TakeBackAlways(1)
	if !ok || gone.Image != "/usr/bin/python3" || len(st.BudgetAlways) != 1 || st.BudgetAlways[0].Image != "/usr/bin/rsync" {
		t.Errorf("take back: %v %+v", ok, st.BudgetAlways)
	}
}

// Re-check 4: nothing showed that a program can't take back (or give) an
// Always allow. aba allow remove, and aba resume --always that gives one,
// need administrator rights (the password at sudo, or Windows' prompt):
// a program running as you, without them, is refused before the record is
// touched. (aba allow list only reads; the record is in ABA's own folder,
// which only an administrator can write.)
func TestOnlyAnAdministratorChangesAllowances(t *testing.T) {
	wasAdmin := elevated
	elevated = func() bool { return false } // (the check alone, whoever runs the test)
	defer func() { elevated = wasAdmin }()
	yesMode = true // (no password prompt: the check alone)
	defer func() { yesMode = false }()
	reloaded := false
	old := allowReload
	allowReload = func() error { reloaded = true; return nil }
	defer func() { allowReload = old }()
	for _, args := range [][]string{{"allow", "remove", "1"}, {"resume", "0123abcd", "--always"}} {
		root := newRoot()
		root.SetArgs(args)
		root.SilenceErrors, root.SilenceUsage = true, true
		err := root.Execute()
		if !errors.Is(err, errNeedsAdmin) {
			t.Errorf("aba %s without administrator rights: %v", strings.Join(args, " "), err)
		}
	}
	if reloaded {
		t.Errorf("an allowance was changed without administrator rights")
	}
}
