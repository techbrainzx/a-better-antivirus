// Command aba-cli forwards terminal commands to an installed copy of ABA.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const protocol = "public-cli-v1"

// Set with -ldflags "-X main.version=..." for releases.
var version = "dev"

const usage = `aba-cli [command] [options]

  aba-cli                     Open the terminal dashboard
  aba-cli status              Check protection status
  aba-cli alerts              Review alerts
  aba-cli help                List commands supported by installed ABA
  aba-cli <command> --help    Show options for a command
  aba-cli --check [--json]    Show both versions and check local CLI access
  aba-cli --version           Show the installed ABA version
  aba-cli --client-version    Show this client's version

Install or update ABA at https://abetterantivirus.com/download/
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, resolveInstalled))
}

func run(args []string, out, errOut io.Writer, resolve func() (string, error)) int {
	if len(args) == 1 {
		switch args[0] {
		case "-h", "--help":
			fmt.Fprint(out, usage)
			return 0
		case "--client-version":
			fmt.Fprintf(out, "aba-cli %s (%s)\n", version, protocol)
			return 0
		}
	}
	// A copy of this client installed in ABA's place must not call itself.
	if len(args) > 0 && args[0] == protocol {
		fmt.Fprintln(errOut, "aba-cli: reserved command. Check that ABA is installed separately from aba-cli.")
		return 2
	}
	// Match only the standalone check. For example, update --check belongs
	// to installed ABA and must retain its terminal and exit status.
	checkJSON := slices.Equal(args, []string{"--check", "--json"}) || slices.Equal(args, []string{"--json", "--check"})
	path, err := resolve()
	if checkJSON || slices.Equal(args, []string{"--check"}) {
		return checkInstallation(path, err, out, checkJSON)
	}
	if err == nil {
		var code int
		code, err = start(path, append([]string{protocol}, args...))
		if err == nil {
			return code
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(errOut, "aba-cli: ABA was not found. Install or update ABA at https://abetterantivirus.com/download/ then run aba-cli status.")
		return 127
	}
	fmt.Fprintf(errOut, "aba-cli: cannot start ABA (%v). Check your ABA installation.\n", err)
	return 126
}

func resolveInstalled() (string, error) {
	path, err := installedPath()
	if err != nil {
		return "", err
	}
	target, err := checkPath(path, false)
	if err != nil {
		return "", err
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	info, err := os.Stat(self)
	if err != nil {
		return "", err
	}
	if os.SameFile(target, info) {
		return "", errors.New("installed ABA points to aba-cli itself")
	}
	return path, nil
}

// Check from the filesystem root down so we never traverse a symlink.
func checkPath(path string, directory bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid ABA installation path")
	}
	if parent := filepath.Dir(path); parent != path {
		if _, err := checkPath(parent, true); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) || !trusted(info) {
		if !directory && info.Mode().IsRegular() && runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
			return nil, fmt.Errorf("cannot execute ABA: %w", os.ErrPermission)
		}
		return nil, fmt.Errorf("unsafe installation path %q", path)
	}
	return info, nil
}

type checkDetails struct {
	ClientVersion    string `json:"client_version"`
	InstalledVersion string `json:"installed_version,omitempty"`
	Interface        string `json:"interface"`
	Availability     string `json:"availability"`
}

func checkInstallation(path string, err error, out io.Writer, asJSON bool) int {
	const denied = "Permission denied. Ask your administrator to check access to ABA."
	const unknown = "Could not verify CLI access. Check your ABA installation."
	d := checkDetails{ClientVersion: version, Interface: protocol}
	report := func(code int, state, message string) int {
		d.Availability = state
		if asJSON {
			json.NewEncoder(out).Encode(struct {
				OK      bool         `json:"ok"`
				Message string       `json:"message"`
				Details checkDetails `json:"details"`
			}{code == 0, message, d})
		} else {
			installed := d.InstalledVersion
			if installed == "" {
				installed = "unknown"
			}
			fmt.Fprintf(out, "Client (aba-cli): %s\nInstalled ABA: %s\n%s: %s\n", version, installed, protocol, message)
		}
		return code
	}

	var stdout, stderr probeOutput
	if err == nil {
		// Only the read-only, non-interactive version request. Never retry
		// without the public interface or print arbitrary child output.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, protocol, "--json", "--version")
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		cmd.WaitDelay = time.Second
		err = cmd.Run()
		if ctx.Err() != nil {
			return report(1, "unknown", "Check timed out. Try again.")
		}
	}
	var exit *exec.ExitError
	switch {
	case errors.Is(err, os.ErrNotExist):
		return report(127, "missing", "ABA was not found. Install ABA and run aba-cli --check again.")
	case errors.Is(err, os.ErrPermission):
		return report(126, "denied", denied)
	case errors.Is(err, errLongReply):
		return report(1, "unknown", unknown)
	case err != nil && !errors.As(err, &exit):
		return report(126, "unknown", "Cannot start ABA safely. Check your installation.")
	}

	var response struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
		Cause   string `json:"cause"`
	}
	parsed := json.Unmarshal(stdout.buf.Bytes(), &response) == nil
	code := 1
	if exit != nil {
		if exit.ExitCode() != -1 {
			code = exit.ExitCode()
		}
		const unknownCommand = `unknown command "` + protocol + `"`
		switch {
		case parsed && (response.Cause == "not-admin" || response.Cause == "elevation-refused"):
			return report(code, "denied", denied)
		case parsed && (response.Cause == "unsupported" || strings.Contains(response.Message, unknownCommand)),
			!parsed && (strings.Contains(stderr.buf.String(), unknownCommand) || strings.Contains(stdout.buf.String(), unknownCommand)):
			return report(code, "unsupported", "Installed ABA does not support this interface. Update ABA.")
		}
	} else if parsed && response.OK {
		// The v1 version response is {"ok":true,"message":"A Better Antivirus <version>"}.
		v, found := strings.CutPrefix(response.Message, "A Better Antivirus ")
		if valid, _ := regexp.MatchString(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`, v); found && valid {
			d.InstalledVersion = v
			return report(0, "available", "Available. Run aba-cli help to list commands.")
		}
	}
	return report(code, "unknown", unknown)
}

// Bound each stream even if an incompatible program writes excessive output.
type probeOutput struct{ buf bytes.Buffer }

var errLongReply = errors.New("unexpectedly long version reply")

func (b *probeOutput) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 8192 {
		return 0, errLongReply
	}
	return b.buf.Write(p)
}
