package cli

import (
	"strings"
	"testing"
)

// Learning mode was removed, but what scripts and older instructions type
// still works: `aba install --learning N` is taken and ignored (with a
// note), and `aba learn` (hidden) only says where trusting several apps at
// once went, whatever flags it's given.
func TestLearningOptionsStillTaken(t *testing.T) {
	for _, c := range []struct {
		args []string
		said bool
	}{
		{[]string{"--yes", "--preset", "strict", "--learning", "3"}, true},
		{[]string{"--yes", "--keep-settings", "--preset", "balanced", "--learning", "0"}, true},
		{[]string{"--yes", "--preset", "strict"}, false},
	} {
		var got installFlags
		cmd := newInstallCmd(func(f installFlags) error { got = f; return nil })
		cmd.SetArgs(c.args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got.learning != c.said || got.preset != map[bool]string{true: c.args[len(c.args)-3], false: "strict"}[c.said] {
			t.Errorf("%v: %+v", c.args, got)
		}
		if f := cmd.Flags().Lookup("learning"); f == nil || !f.Hidden {
			t.Error("--learning should be there, hidden")
		}
	}
	if !strings.Contains(learningRemoved, "learning mode was removed") || !strings.Contains(learningRemoved, "aba trust") {
		t.Errorf("note: %q", learningRemoved)
	}

	root := newRoot()
	for _, args := range [][]string{{"learn"}, {"learn", "--days", "3"}, {"learn", "--extend", "2"}, {"learn", "--stop"}, {"learn", "--trust", "f51542e2a22a"}} {
		cmd, rest, err := root.Find(args)
		if err != nil || cmd.Name() != "learn" || !cmd.Hidden {
			t.Fatalf("%v: %v (hidden %v)", args, err, cmd.Hidden)
		}
		if err := cmd.ParseFlags(rest); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// `aba trust` takes several alerts (the app's History, ticked), up to 50.
func TestTrustTakesSeveral(t *testing.T) {
	c := trustCmd()
	if c.Args(c, []string{"7f3a"}) != nil || c.Args(c, []string{"7f3a", "91bc", "0d2e"}) != nil {
		t.Fatal("one or several alerts")
	}
	if c.Args(c, nil) == nil || c.Args(c, make([]string, maxTrustAtOnce+1)) == nil {
		t.Fatal("none, or too many")
	}
}
