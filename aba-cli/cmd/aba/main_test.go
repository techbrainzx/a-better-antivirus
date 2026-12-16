package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestLocalCommands(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, 0, "aba-cli status"},
		{[]string{"-h"}, 0, "aba-cli help"},
		{[]string{"--client-version"}, 0, protocol},
		{[]string{protocol, "status"}, 2, "reserved command"},
	} {
		var out, errOut bytes.Buffer
		code := run(tc.args, &out, &errOut, func() (string, error) {
			t.Fatal("unexpected launch")
			return "", nil
		})
		if code != tc.code || !strings.Contains(out.String()+errOut.String(), tc.want) ||
			(code == 0 && errOut.Len() != 0) || (code != 0 && out.Len() != 0) {
			t.Errorf("%v: got code %d, stdout %q, stderr %q", tc.args, code, out.String(), errOut.String())
		}
	}
}

func TestLaunchFailures(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		want string
	}{
		{fmt.Errorf("missing: %w", os.ErrNotExist), 127, "Install or update"},
		{os.ErrPermission, 126, "cannot start ABA"},
	} {
		var out, errOut bytes.Buffer
		code := run([]string{"status"}, &out, &errOut, func() (string, error) {
			return "", tc.err
		})
		if code != tc.code || out.Len() != 0 || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("got code %d, stdout %q, stderr %q", code, out.String(), errOut.String())
		}
	}
}

func TestInstalledPath(t *testing.T) {
	for _, key := range []string{"PATH", "ProgramFiles", "ProgramW6432"} {
		t.Setenv(key, filepath.Join(t.TempDir(), "fake-install"))
	}
	path, err := installedPath()
	if err != nil || !filepath.IsAbs(path) || strings.Contains(path, "fake-install") {
		t.Fatalf("unexpected ABA path %q (%v)", path, err)
	}
	switch runtime.GOOS {
	case "darwin":
		if path != "/Library/Application Support/File Access Monitor/File Access Monitor.app/Contents/MacOS/famsvc" {
			t.Errorf("unexpected macOS path %q", path)
		}
	case "linux":
		if path != "/usr/local/lib/file-access-monitor/aba" {
			t.Errorf("unexpected Linux path %q", path)
		}
	case "windows":
		if !strings.HasSuffix(path, `\File Access Monitor\aba.exe`) {
			t.Errorf("unexpected Windows path %q", path)
		}
	}
	if _, err := checkPath("aba", false); err == nil {
		t.Error("accepted relative path")
	}
	root := filepath.VolumeName(path) + string(os.PathSeparator)
	if _, err := checkPath(root, true); err != nil {
		t.Errorf("failed to validate system root: %v", err)
	}
	if _, err := checkPath(root, false); err == nil {
		t.Error("accepted a directory as the installed executable")
	}
}

type fileWithMode struct {
	os.FileInfo
	mode os.FileMode
}

func (f fileWithMode) Mode() os.FileMode { return f.mode }
func (f fileWithMode) IsDir() bool       { return f.mode.IsDir() }

func TestUnixPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	// Exercise permission checks with a root-owned file's metadata without
	// changing system files or requiring administrator privileges.
	root, err := os.Lstat("/")
	if err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[os.FileMode]bool{
		0o755: true, 0o644: false, 0o775: false, 0o757: false,
		os.ModeDir | 0o755: true, os.ModeDir | 0o775: false,
		os.ModeSetuid | 0o755: false, os.ModeSetgid | 0o755: false,
	} {
		if trusted(fileWithMode{root, mode}) != want {
			t.Errorf("unexpected trust decision for %s", mode)
		}
	}
}

type invocation struct {
	Args  []string
	Dir   string
	Input string
}

// Use this test binary for both ends. No test launches an installed ABA.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "client-test":
			os.Exit(run(os.Args[2:], os.Stdout, os.Stderr, func() (string, error) {
				return os.Args[0], nil
			}))
		case "public-cli-v1":
			if slices.Equal(os.Args[2:], []string{"--json", "--version"}) {
				if reply := os.Getenv("TEST_VERSION_REPLY"); reply != "" {
					fmt.Fprint(os.Stdout, reply)
					fmt.Fprint(os.Stderr, os.Getenv("TEST_VERSION_STDERR"))
					if os.Getenv("TEST_VERSION_FAIL") == "1" {
						os.Exit(37)
					}
					os.Exit(0)
				}
			}
			input, err := io.ReadAll(os.Stdin)
			if err != nil {
				panic(err)
			}
			dir, err := os.Getwd()
			if err != nil {
				panic(err)
			}
			if err := json.NewEncoder(os.Stdout).Encode(invocation{os.Args[2:], dir, string(input)}); err != nil {
				panic(err)
			}
			fmt.Fprint(os.Stderr, "backend stderr")
			os.Exit(37)
		}
	}
	os.Exit(m.Run())
}

func TestTerminalContract(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{}, {"--version"}, {"help"}, {"status", "--json"}, {"alerts", "--help"}, {"update", "--check"}, {"--json", "update", "--check"},
		{"some-command", "--yes", "--", "", "a b", `a"b`, `C:\two words\`, "$x & * | %TEMP%", "雪"},
	} {
		cmd := exec.Command(exe, append([]string{"client-test"}, args...)...)
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader("input\n")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 37 || stderr.String() != "backend stderr" {
			t.Fatalf("%v: %v, stderr %q", args, err, stderr.String())
		}
		var got invocation
		if err := json.Unmarshal(output, &got); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(args, got.Args) || got.Dir != dir || got.Input != "input\n" {
			t.Errorf("%v: unexpected invocation %+v", args, got)
		}
	}
}

func TestCheckInstallation(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const success = `{"ok":true,"message":"A Better Antivirus v4.5.6-rc.1+build"}`
	for _, tc := range []struct {
		name                   string
		resolveErr             error
		reply, stderr          string
		code                   int
		state, installed, hint string
	}{
		{"available", nil, success, "private", 0, "available", "v4.5.6-rc.1+build", "Available"},
		{"missing", fmt.Errorf("private: %w", os.ErrNotExist), "", "", 127, "missing", "", "Install ABA"},
		{"denied", fmt.Errorf("private: %w", os.ErrPermission), "", "", 126, "denied", "", "Permission denied"},
		{"unsafe", errors.New("private"), "", "", 126, "unknown", "", "safely"},
		{"older", nil, `{"ok":false,"message":"unknown command \"public-cli-v1\" for \"aba\"","cause":"unknown"}`, "", 37, "unsupported", "", "Update ABA"},
		{"legacy", nil, " ", `unknown command "public-cli-v1" for "aba"`, 37, "unsupported", "", "Update ABA"},
		{"refused", nil, `{"ok":false,"cause":"not-admin","message":"private"}`, "", 37, "denied", "", "Permission denied"},
		{"unrelated failure", nil, `{"ok":false,"message":"private"}`, "", 37, "unknown", "", "Could not verify"},
		{"nonzero success", nil, success, "", 37, "unknown", "", "Could not verify"},
		{"invalid", nil, "private", "", 1, "unknown", "", "Could not verify"},
		{"oversized", nil, success + strings.Repeat(" ", 8193), "", 1, "unknown", "", "Could not verify"},
		{"extra line", nil, success + "\n" + success, "", 1, "unknown", "", "Could not verify"},
		{"control characters", nil, `{"ok":true,"message":"A Better Antivirus v1\nprivate"}`, "", 1, "unknown", "", "Could not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TEST_VERSION_REPLY", tc.reply)
			t.Setenv("TEST_VERSION_STDERR", tc.stderr)
			t.Setenv("TEST_VERSION_FAIL", "0")
			if tc.code == 37 {
				t.Setenv("TEST_VERSION_FAIL", "1")
			}
			for _, args := range [][]string{{"--check"}, {"--check", "--json"}, {"--json", "--check"}} {
				var out, errOut bytes.Buffer
				code := run(args, &out, &errOut, func() (string, error) { return exe, tc.resolveErr })
				if code != tc.code || errOut.Len() != 0 || strings.Contains(out.String(), "private") || !strings.Contains(out.String(), tc.hint) {
					t.Fatalf("%v: got code %d, stdout %q, stderr %q", args, code, out.String(), errOut.String())
				}
				if len(args) == 1 {
					installed := tc.installed
					if installed == "" {
						installed = "unknown"
					}
					if !strings.Contains(out.String(), "Client (aba-cli): "+version+"\nInstalled ABA: "+installed+"\n"+protocol) {
						t.Fatalf("unexpected versions: %q", out.String())
					}
					continue
				}
				var result struct {
					OK      bool         `json:"ok"`
					Message string       `json:"message"`
					Details checkDetails `json:"details"`
				}
				if err := json.Unmarshal(out.Bytes(), &result); err != nil || strings.Count(out.String(), "\n") != 1 ||
					result.OK != (code == 0) || result.Message == "" || result.Details != (checkDetails{version, tc.installed, protocol, tc.state}) {
					t.Fatalf("unexpected JSON: %q (%v)", out.String(), err)
				}
			}
		})
	}
}
