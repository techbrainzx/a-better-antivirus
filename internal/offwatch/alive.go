package offwatch

// The service's sign of life: every minute it writes the time and the
// system's own clocks to a small file of its own (AliveFile, in ABA's data
// folder, which only administrators can change). When ABA starts again
// after something ended it, the time off is counted from there, to within a
// minute, and without the computer's sleep.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// AliveEvery is how often the service writes it.
const AliveEvery = time.Minute

// Alive is one sign of life.
type Alive struct {
	At    time.Time    `json:"at"`
	Boot  time.Time    `json:"boot,omitzero"`
	Clock config.Clock `json:"clock"`
}

// AliveFile is where it's kept.
func AliveFile() string { return filepath.Join(paths.DataDir(), "alive.json") }

// WriteAlive notes that the service is running, now.
func WriteAlive() error {
	b, err := json.Marshal(Alive{At: time.Now(), Boot: BootTime(), Clock: ClockNow()})
	if err != nil {
		return err
	}
	tmp := AliveFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, AliveFile())
}

// readAlive is the last sign of life (nil: none).
func readAlive(file string) *Alive {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	var a Alive
	if json.Unmarshal(b, &a) != nil || a.At.IsZero() {
		return nil
	}
	return &a
}

// lastSign is the latest sign of life: the state's heartbeat, or the alive
// file's when that's later and from this start of the computer (its
// clocks are only worth anything then).
func lastSign(beat time.Time, a *Alive, boot time.Time) (time.Time, *config.Clock) {
	if a == nil || !a.At.After(beat) || !sameBoot(a.Boot, boot) {
		return beat, nil
	}
	c := a.Clock
	if c.Up <= 0 {
		return a.At, nil
	}
	return a.At, &c
}
