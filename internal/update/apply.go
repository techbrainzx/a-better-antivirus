package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Dir holds downloaded updates and the rollback copy, somewhere only
// administrators and the service can write to (updatesDir, per system).
func Dir() string { return dirOf() }

// What Apply works on (tests point them at folders of their own and a fake
// service).
var (
	dirOf         = updatesDir
	cliTarget     = paths.InstalledCLI
	serviceTarget = paths.InstalledService
	placesTarget  = baits.PlacesFile
	serviceStop   = svcctl.Stop
	serviceStart  = svcctl.Start
	labelProgram  = install.LabelProgramFiles
)

// ErrRestored accompanies the original failure only when every rollback
// step and the restart of the previous service succeeded.
var ErrRestored = errors.New("previous version restored")

// Apply installs the verified exe at src as the CLI and the service binary,
// with the bait places and the desktop app that
// came with it, then
// restarts the service. If the new service doesn't come up, the previous
// binaries (the app's too) are put back and restarted.
func Apply(src string, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if !paths.Under(src, Dir()) {
		return fmt.Errorf("refusing to install %s: updates must come from %s", src, Dir())
	}
	// Never fall back to a rollback file left by a different update.
	// The CLI and service can differ after an interrupted installation.
	backup := filepath.Join(Dir(), "rollback.exe")
	if err := install.CopyFile(serviceTarget(), backup); err != nil {
		return fmt.Errorf("back up the current service: %w", err)
	}
	// On macOS the CLI and the service share one executable.
	separateCLI := !paths.Same(cliTarget(), serviceTarget())
	cliBackup := filepath.Join(Dir(), "rollback-cli.exe")
	var hadCLI, hadApp bool
	var err error
	if separateCLI {
		if hadCLI, err = backupOptional(cliTarget(), cliBackup); err != nil {
			return fmt.Errorf("back up the current CLI: %w", err)
		}
	}
	appSrc := AppBeside(src)
	withApp := fileExists(appSrc) && appWanted()
	appBackup := filepath.Join(Dir(), "rollback-app.exe")
	if withApp {
		if hadApp, err = backupOptional(appTarget(), appBackup); err != nil {
			return fmt.Errorf("back up the current app: %w", err)
		}
	}
	if err := serviceStop(); err != nil {
		return fmt.Errorf("stop the service: %w", err)
	}

	// Only undo completed steps. A failed CopyFile restores its own target.
	// Attempt every repair and the restart even if another repair failed.
	var undo []func() error
	rollback := func(cause error) error {
		logf("update: %v; rolling back", cause)
		var failed error
		for i := len(undo) - 1; i >= 0; i-- {
			failed = errors.Join(failed, undo[i]())
		}
		if _, err := labelProgram(); err != nil {
			failed = errors.Join(failed, fmt.Errorf("label restored program files: %w", err))
		}
		if err := serviceStart(); err != nil && !errors.Is(err, svcctl.ErrStillStarting) {
			failed = errors.Join(failed, fmt.Errorf("restart the previous service: %w", err))
		}
		if failed != nil {
			logf("update: rollback incomplete: %v", failed)
			return errors.Join(cause, fmt.Errorf("rollback incomplete: %w", failed))
		}
		return errors.Join(cause, ErrRestored)
	}
	if separateCLI {
		if err := install.CopyFile(src, cliTarget()); err != nil {
			return rollback(fmt.Errorf("install CLI: %w", err))
		}
		undo = append(undo, func() error {
			if hadCLI {
				return install.CopyFile(cliBackup, cliTarget())
			}
			return removeProgram(cliTarget())
		})
	}
	if err := install.CopyFile(src, serviceTarget()); err != nil {
		return rollback(fmt.Errorf("install service: %w", err))
	}
	undo = append(undo, func() error { return install.CopyFile(backup, serviceTarget()) })

	// Lists are optional. Without a safe snapshot, leave the old list in
	// place and let the service fetch its own.
	putList := func(src, dst, name string) {
		restore, err := replaceList(src, dst)
		if restore != nil {
			undo = append(undo, restore)
		}
		if err != nil {
			logf("update: %s wasn't installed: %v", name, err)
		}
	}
	if places := PlacesBeside(src); fileExists(places) {
		putList(places, placesTarget(), "the list of bait places")
	}
	// SELinux: an install from before ABA labelled its program files (or a
	// system relabelled since) gets them labelled now, so that the new
	// service runs as an ordinary service and can watch the baits.
	if how, err := labelProgram(); err != nil {
		logf("update: labelling the program for SELinux: %v", err)
	} else if how != "" {
		logf("update: program files labelled for SELinux (%s)", how)
	}
	// Not worth failing the update over: protection doesn't depend on it.
	if withApp {
		// Installing the launcher can fail after the app itself changed.
		undo = append(undo, func() error { return restoreApp(appBackup, hadApp) })
		if err := appInstall(appSrc); err != nil {
			logf("update: the ABA app wasn't installed: %v", err)
		}
	}
	if err := serviceStart(); errors.Is(err, svcctl.ErrStillStarting) {
		// (A slow PC: the new version is starting, not failing. Rolling
		// back now would stop it half way.)
		logf("update: the new version is still starting; it finishes by itself")
	} else if err != nil {
		return rollback(fmt.Errorf("the new version failed to start: %w", err))
	}
	return nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// Cleanup removes old downloads, keeping keep (the file in use, if any, with
// what came with it) and the rollback copies.
func Cleanup(keep string) {
	files, _ := filepath.Glob(filepath.Join(Dir(), "aba-*.exe*"))
	places, _ := filepath.Glob(filepath.Join(Dir(), "aba-*.places.txt*"))
	for _, f := range append(files, places...) {
		if keep != "" && (paths.Same(f, keep) || paths.Same(f, PlacesBeside(keep)) || paths.Same(f, AppBeside(keep))) {
			continue
		}
		if strings.HasSuffix(strings.ToLower(f), "rollback.exe") {
			continue
		}
		os.Remove(f)
	}
}

// replaceList keeps the previous list in memory until startup succeeds.
// WriteList can fail checking permissions after it has replaced the file.
func replaceList(src, dst string) (func() error, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return nil, err
	}
	previous, err := os.ReadFile(dst)
	if errors.Is(err, os.ErrNotExist) {
		return func() error {
			if err := os.Remove(dst); !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}, install.WriteList(dst, b)
	}
	if err != nil {
		return nil, err
	}
	return func() error { return install.WriteList(dst, previous) }, install.WriteList(dst, b)
}
