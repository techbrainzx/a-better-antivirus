package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Temporary grants live in the administrator-only seal folder, never in
// ignore, LetRun, or a settings backup. Old versions cannot interpret them
// as permanent. One file per alert also means unrelated settings saves and
// undo operations cannot resurrect, merge or extend a grant.
type TimedTrust struct {
	AlertID string        `json:"alertId"`
	Rule    IgnoreRule    `json:"rule"`
	For     string        `json:"for"`
	At      time.Time     `json:"at"`
	Up      time.Duration `json:"up"`
	Boot    string        `json:"boot"`
	// Checksum binds even fields that would otherwise default to broader
	// scope when missing. Access control, not this digest, protects the file.
	Checksum string `json:"checksum,omitempty"`
	file     string
	ended    *atomic.Bool
}

var timedAlertID = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$`)

func ValidTrustPeriod(period string) bool {
	return period == "10m" || period == "1h" || period == "restart"
}

func (g TimedTrust) Expires() time.Time {
	switch g.For {
	case "10m":
		return g.At.Add(10 * time.Minute)
	case "1h":
		return g.At.Add(time.Hour)
	}
	return time.Time{}
}

func (g TimedTrust) checksum() string {
	g.Checksum = ""
	b, err := json.Marshal(g)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (g TimedTrust) ID() string {
	if len(g.Checksum) != 64 {
		return ""
	}
	return g.Checksum[:12]
}

type trustClock struct {
	at   time.Time
	up   time.Duration
	boot string
}

func readTrustClock() trustClock {
	boot, up := trustBoot()
	return trustClock{time.Now().UTC(), up, boot}
}

func (g TimedTrust) validAt(now trustClock) bool {
	if !ValidTrustPeriod(g.For) || g.Boot == "" || now.boot != g.Boot || g.Up <= 0 || now.up < g.Up ||
		g.At.IsZero() || now.at.Before(g.At) {
		return false
	}
	elapsed := now.up - g.Up
	// Never extend a grant on a clock correction. Allow for clock sampling
	// jitter, but fail closed on a jump in either direction.
	if delta := now.at.Sub(g.At) - elapsed; delta < -2*time.Second || delta > 2*time.Second {
		return false
	}
	end := g.Expires()
	return g.For == "restart" || now.at.Before(end) && elapsed < end.Sub(g.At)
}

// Active is checked after matching the pins, even on a cached classifier.
// Re-read the small grant to catch revocation even if service reload failed.
func (g TimedTrust) Active() bool {
	return g.activeWith(readTrustClock)
}

func (g TimedTrust) activeWith(clock func() trustClock) bool {
	if g.ended == nil || g.ended.Load() {
		return false
	}
	b, err := os.ReadFile(g.file)
	if err != nil || len(b) == 0 {
		return false
	}
	var saved TimedTrust
	if json.Unmarshal(b, &saved) != nil || saved.Checksum != g.Checksum || saved.checksum() != g.Checksum || g.checksum() != g.Checksum {
		return false
	}
	return g.checkTime(clock())
}

func (g TimedTrust) checkTime(now trustClock) bool {
	if g.ended == nil || g.ended.Load() {
		return false
	}
	if g.validAt(now) {
		return true
	}
	// A corrected clock must not reactivate a grant already observed to
	// have expired. Even on a write error this loaded copy stays dead.
	_ = g.Revoke()
	return false
}

// Revoke leaves an empty receipt. Even a retry after a partial answer
// (e.g. a failed reload) cannot start another timer on this catch.
func (g TimedTrust) Revoke() error {
	if g.ended == nil {
		return errors.New("no temporary trust record")
	}
	g.ended.Store(true)
	return writeFileAtomic(g.file, nil)
}

func timedDir() string { return filepath.Join(SealDir(), "timed") }

// SaveTimedTrust is called under LockAlerts, after rechecking the catch.
func SaveTimedTrust(id string, rule IgnoreRule, period string) (TimedTrust, error) {
	if err := makeSealDir(SealDir()); err != nil {
		return TimedTrust{}, err
	}
	if err := makeSealDir(timedDir()); err != nil {
		return TimedTrust{}, err
	}
	return saveTimedTrust(timedDir(), id, rule, period, readTrustClock())
}

// ValidTimedRule is shared by issuance and loading. A real-data rule
// would cover all real stores, whose watcher deduplicates for the life of
// the process. Temporary trust is limited to identifiable baits and traps.
func ValidTimedRule(r IgnoreRule) bool {
	if r.Tricks || r.Run != nil || len(r.Folders) != 0 || len(r.Baits) == 0 ||
		r.Path == "" || strings.ContainsAny(r.Path, "*?") ||
		r.AccountID != "" && !ValidAccountID(r.AccountID) ||
		r.SHA256 == "" && r.Signer == "" && r.CommandLine == "" && r.StarterSHA256 == "" {
		return false
	}
	for _, id := range r.Baits {
		if id == "" || strings.EqualFold(CatalogBaitID(id), RealDataBait) {
			return false
		}
	}
	return true
}

func saveTimedTrust(dir, id string, r IgnoreRule, period string, now trustClock) (TimedTrust, error) {
	var zero TimedTrust
	if !timedAlertID.MatchString(id) || !ValidTrustPeriod(period) || !ValidTimedRule(r) {
		return zero, errors.New("cannot trust this catch temporarily")
	}
	file := filepath.Join(dir, id+".json")
	if b, err := os.ReadFile(file); err == nil {
		if g, ok := decodeTimedTrust(file, b, now); ok && g.For == period && g.Rule.ID() == r.ID() {
			return g, nil
		}
		return zero, errors.New("this catch already had a different or expired temporary decision")
	} else if !errors.Is(err, os.ErrNotExist) {
		return zero, err
	}
	g := TimedTrust{AlertID: id, Rule: r, For: period, At: now.at, Up: now.up, Boot: now.boot, file: file, ended: new(atomic.Bool)}
	g.Checksum = g.checksum()
	if !g.validAt(now) || g.ID() == "" {
		return zero, errors.New("couldn't verify this computer's boot session and clock")
	}
	if err := writeJSONAtomic(file, g); err != nil {
		return zero, err
	}
	return g, nil
}

func decodeTimedTrust(file string, b []byte, now trustClock) (TimedTrust, bool) {
	var g TimedTrust
	if json.Unmarshal(b, &g) != nil || g.ID() == "" || g.Checksum != g.checksum() || !timedAlertID.MatchString(g.AlertID) ||
		filepath.Base(file) != g.AlertID+".json" || !ValidTimedRule(g.Rule) {
		return TimedTrust{}, false
	}
	g.file, g.ended = file, new(atomic.Bool)
	return g, g.checkTime(now)
}

func loadTimedTrust(dir string) []TimedTrust {
	files, _ := os.ReadDir(dir)
	var grants []TimedTrust
	if len(files) == 0 {
		return nil
	}
	for _, f := range files {
		name := f.Name()
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !f.Type().IsRegular() || !timedAlertID.MatchString(id) {
			continue
		}
		file := filepath.Join(dir, name)
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if len(b) == 0 {
			// Once the alert is gone there's no retry to guard against.
			if _, err := os.Stat(filepath.Join(paths.AlertsDir(), name)); errors.Is(err, os.ErrNotExist) {
				_ = os.Remove(file)
			}
			continue
		}
		if g, ok := decodeTimedTrust(file, b, readTrustClock()); ok {
			grants = append(grants, g)
		}
	}
	return grants
}

func (g TimedTrust) Description() string {
	if g.For == "restart" {
		return "until this computer restarts"
	}
	return fmt.Sprintf("until %s or computer restart", g.Expires().Local().Format(time.RFC3339))
}
