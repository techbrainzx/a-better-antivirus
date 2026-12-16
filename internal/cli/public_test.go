package cli

import (
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Exercise help for every command in this build, including descendants of
// hidden parents. No actual command (including the dashboard) should run.
func TestPublicCommandTree(t *testing.T) {
	var walk func(*cobra.Command, []string, bool)
	walk = func(parent *cobra.Command, path []string, hidden bool) {
		for _, c := range parent.Commands() {
			next := append(slices.Clone(path), c.Name())
			private := hidden || c.Hidden
			root := newRoot()
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			err := executePublic(root, append(next, "--help"))
			if (err != nil) != private {
				t.Errorf("help for %q, private=%t: %v", next, private, err)
			}
			walk(c, next, private)
		}
	}
	walk(newRoot(), nil, false)
}

func TestPublicCLIJSON(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--json", "--version"}, "A Better Antivirus"},
		{[]string{"--json=1", "help", "status"}, "--once"},
		{[]string{"--yes", "status", "--help", "--json=true"}, "--once"},
		{[]string{"--json", "update", "-y", "--help"}, "--check"},
		{[]string{"--json", "alerts", "show", "--help"}, "alerts show"},
	} {
		code, lines := runJSON(t, append([]string{"public-cli-v1"}, tc.args...)...)
		res := lastResult(t, lines)
		if code != 0 || len(lines) != 1 || !res.OK || !strings.Contains(res.Message, tc.want) {
			t.Errorf("%q: exit %d, output %q", tc.args, code, lines)
		}
	}
	// A private entry point still works for the original callers.
	code, lines := runJSON(t, "service", "run", "--help", "--json")
	if code != 0 || !strings.Contains(lastResult(t, lines).Message, "--console") {
		t.Errorf("private help: exit %d, output %q", code, lines)
	}
}

func TestPublicRejectsPrivate(t *testing.T) {
	for _, args := range [][]string{
		{"service", "run", "--help"},
		{"-h", "service", "restart"},
		{"help", "service", "run"},
		{"help", "--", "update", "apply"},
		{"update", "apply", "--help"},
		{"update", "--help", "--", "apply"},
		{"--popup", "status", "--help"},
		{"--elevated-pause=false", "--version"},
		{"--yes=false", "--version"},
		{"update", "-y=false", "--help"},
		{"uninstall", "--from-app=true", "--help"},
		{"install", "--learning", "2", "--help"},
		{cobra.ShellCompRequestCmd, "service", ""},
		{cobra.ShellCompNoDescRequestCmd, "service", ""},
		{"completion", "bash"},
		{publicCLI, "--version"},
		{"--", publicCLI, "--version"},
	} {
		code, lines := runJSON(t, append([]string{publicCLI, "--json"}, args...)...)
		res := lastResult(t, lines)
		if code != 1 || len(lines) != 1 || res.OK || res.Message == "" || strings.Contains(res.Message, "--console") {
			t.Errorf("%q: exit %d, output %q", args, code, lines)
		}
	}
}

func TestPublicDispatch(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{}, "aba"},
		{[]string{"read", "-v", "--", "--private"}, "inspect"},
		{[]string{"read", "-vp", "value"}, ""},
		{[]string{"internal", "child"}, ""},
		{[]string{"read", "internal"}, ""},
	} {
		root := &cobra.Command{Use: "aba", SilenceErrors: true, SilenceUsage: true}
		denied := errors.New("permission check")
		var calls []string
		run := func(c *cobra.Command, args []string) error {
			calls = append(calls, c.Name())
			if c.Name() == "inspect" && !slices.Equal(args, []string{"--private"}) {
				t.Errorf("positionals changed: %q", args)
			}
			return denied
		}
		root.RunE = run
		read := &cobra.Command{Use: "inspect [value]", Aliases: []string{"read"}, RunE: run}
		read.Flags().BoolP("verbose", "v", false, "")
		read.Flags().BoolP("private", "p", false, "")
		read.Flags().MarkHidden("private")
		private := func() *cobra.Command {
			return &cobra.Command{Use: "secret", Aliases: []string{"internal"}, Hidden: true, RunE: run}
		}
		hidden := private()
		hidden.AddCommand(&cobra.Command{Use: "child", RunE: run})
		read.AddCommand(private())
		root.AddCommand(read, hidden)
		err := executePublic(root, tc.args)
		if tc.want == "" {
			if err == nil || len(calls) != 0 {
				t.Errorf("%q: calls %v, error %v", tc.args, calls, err)
			}
		} else if !errors.Is(err, denied) || !slices.Equal(calls, []string{tc.want}) {
			t.Errorf("%q: calls %v, error %v", tc.args, calls, err)
		}
	}
}

func TestPublicElevatedArgs(t *testing.T) {
	original := []string{publicCLI, "ignore", "add", "--", pauseFlag}
	for _, pause := range []bool{true, false} {
		want := original[1:]
		if pause {
			want = append([]string{pauseFlag}, want...)
		}
		if got := elevatedArgs(original, pause); !slices.Equal(got, want) {
			t.Errorf("pause=%t: got %q, want %q", pause, got, want)
		}
	}
}

func TestPublicAdminHint(t *testing.T) {
	if runtime.GOOS == "windows" || isAdmin() {
		t.Skip("requires an unprivileged Unix account")
	}
	t.Setenv("PATH", t.TempDir()) // sudo is unavailable, even at a terminal
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"installed-backend", publicCLI, "install", "--ntfy-topic", "private-value"}
	err := requireAdmin()
	if err == nil || !strings.Contains(err.Error(), "aba-cli") || !strings.Contains(err.Error(), "administrator terminal") {
		t.Fatalf("missing public admin hint: %v", err)
	}
	for _, a := range os.Args {
		if strings.Contains(err.Error(), a) {
			t.Fatalf("public hint echoed %q", a)
		}
	}
	os.Args = []string{"aba", "install"}
	if err := requireAdmin(); err == nil || !strings.Contains(err.Error(), "sudo aba install") {
		t.Errorf("original sudo hint changed: %v", err)
	}
}
