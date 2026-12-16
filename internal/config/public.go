package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// What ABA knows is worth more to a stealer than to anyone else: state.json
// lists every bait, config.json says which programs you trusted with which
// bait, the alerts and the log name baits too. Anything running as you could
// once read all of it, and simply walk around every tripwire.
//
// So the data folder is for SYSTEM and administrators only, and the little
// that's safe to show without admin rights (is it running, is it healthy, is
// something frozen) goes in a separate file anyone may read: Public.

// Public is what the dashboard shows without admin rights. No paths, no bait
// names, no program names, no alert contents. And not how ABA is set to
// respond: "alerts only" tells a stealer it can read
// what it likes and will only be reported, not stopped.
type Public struct {
	Version      string       `json:"version"`
	Heartbeat    time.Time    `json:"heartbeat"`
	Health       []HealthItem `json:"health,omitempty"`
	Baits        int          `json:"baits"`        // active
	BaitsHealthy int          `json:"baitsHealthy"` // of those, healthy
	// BaitsArmed: of those, watched right now (State.ArmedBaits, E04).
	// Absent in files from older services: unknown.
	BaitsArmed *int `json:"baitsArmed,omitempty"`
	AutoUpdate bool `json:"autoUpdate"`
	// UpdateChannel is "stable" or "beta" (Config.UpdateChannel), so that
	// `aba update --check` without admin rights checks the right one.
	// Absent in files from services before the beta channel.
	UpdateChannel string        `json:"updateChannel,omitempty"`
	Update        *UpdateStatus `json:"update,omitempty"`
	IsolatedSince *time.Time    `json:"isolatedSince,omitempty"`
	Frozen        int           `json:"frozen"`
	Blocked       int           `json:"blocked"`
	Alerts        int           `json:"alerts"`     // in history
	OpenAlerts    int           `json:"openAlerts"` // not yet answered
	// CutOff: of the open alerts, how many have their program cut off now
	// (alerts.CutOff). Absent in files from services before v0.11.
	CutOff *int `json:"cutOff,omitempty"`
	// Waiting: of the open alerts, how many wait for an answer
	// (alerts.Answers; a test waits for nothing). Absent before v0.11.
	Waiting *int `json:"waiting,omitempty"`
	// Latest is the newest alert that wasn't only noted (a catch, a
	// warning, ABA's safe test): when, whether it was the test, whether it's
	// still open. Only that: no name, path or ID. For the icon in the
	// taskbar's corner (the notification area). Absent: none, or a service from
	// before it.
	Latest *PublicAlert `json:"latest,omitempty"`
	// IconOff: the icon in the taskbar's corner is switched off
	// (Config.IconOff): the ones still showing go away.
	IconOff    bool           `json:"trayOff,omitempty"`
	SignIns    []PublicSignIn `json:"signIns,omitempty"`
	RemoteKeys bool           `json:"remoteKeys,omitempty"`
	ToolHeld   bool           `json:"toolHeld,omitempty"`
	ToolUnsure bool           `json:"toolUnsure,omitempty"`
	ToolLooked time.Time      `json:"toolLooked,omitzero"`
	ToolNames  []string       `json:"toolNames,omitempty"`
}

// PublicSignIn is one of Public.SignIns.
type PublicSignIn struct {
	Kind    string `json:"kind"`    // "ssh" or "rdp"
	Account string `json:"account"` // uid, or SID on Windows
	Admin   bool   `json:"admin,omitempty"`
	Session uint32 `json:"session,omitempty"` // Windows' session (rdp)
}

// PublicAlert is all Public says about one alert.
type PublicAlert struct {
	Time time.Time `json:"time"`
	Test bool      `json:"test,omitempty"`
	Open bool      `json:"open,omitempty"`
}

// MakePublic boils config and state down to what's safe to show.
func MakePublic(cfg *Config, st *State, version string, alerts, open int) *Public {
	p := &Public{Version: version, AutoUpdate: cfg.AutoUpdate, UpdateChannel: "stable", Alerts: alerts, OpenAlerts: open, IconOff: cfg.IconOff}
	if strings.EqualFold(strings.TrimSpace(cfg.UpdateChannel), "beta") {
		p.UpdateChannel = "beta"
	}
	if st == nil {
		return p
	}
	p.Heartbeat = st.Heartbeat
	p.setStatus(st.Health, st.Update)
	p.Frozen, p.Blocked = len(st.Frozen), len(st.Blocked)
	if st.Isolation != nil {
		since := st.Isolation.Since
		p.IsolatedSince = &since
	}
	for _, b := range st.Baits {
		if b.Status == "retired" {
			continue
		}
		p.Baits++
		if b.Status == "ok" {
			p.BaitsHealthy++
		}
	}
	// (as of the service's own last check-in: the reader judges the heartbeat's age)
	armed := st.ArmedBaits(cfg, st.Heartbeat)
	p.BaitsArmed = &armed
	return p
}

var publicShieldCounts = regexp.MustCompile(`^[0-9]+ names blocked; [0-9]+ lookups blocked today$`)

// Health diagnostics can list waiting baits, paths and program names. Update
// results can include an entire OS error. Keep the status and safe counters
// without sharing the service's mutable records or its free-form diagnostics.
func (p *Public) setStatus(health []HealthItem, update *UpdateStatus) {
	p.Health = make([]HealthItem, len(health))
	for i, h := range health {
		item := HealthItem{Name: h.Name, OK: h.OK, Known: h.Known}
		if h.Name == "File auditing" && h.Detail == "on" ||
			h.Name == "NetShield" && publicShieldCounts.MatchString(h.Detail) {
			item.Detail = h.Detail
		}
		p.Health[i] = item
	}
	if update != nil {
		u := *update
		u.LastResult = ""
		p.Update = &u
	}
}

// View turns Public back into the shapes the dashboard draws from. Counts
// survive; everything that was left out stays out (entries are blank).
func (p *Public) View() (*Config, *State) {
	cfg := &Config{AutoUpdate: p.AutoUpdate, Responses: map[Tier][]Action{}}
	if p.UpdateChannel == "beta" {
		cfg.UpdateChannel = "beta"
	}
	st := NewState()
	st.Heartbeat, st.Health, st.Update, st.ServiceVersion = p.Heartbeat, p.Health, p.Update, p.Version
	st.Frozen = make([]FrozenProcess, p.Frozen)
	st.Blocked = make([]BlockedProgram, p.Blocked)
	if p.IsolatedSince != nil {
		st.Isolation = &Isolation{Since: *p.IsolatedSince}
	}
	for i := 0; i < p.Baits; i++ {
		status := "ok"
		if i >= p.BaitsHealthy {
			status = "error"
		}
		st.Baits[string(rune('a'+i%26))+string(rune('0'+i/26))] = &BaitState{Status: status}
	}
	return cfg, st
}

// SavePublic writes the status file anyone may read. Where a new file isn't
// readable by everyone just because of the folder it's in, readableByAll
// (protect_<os>.go) opens it up.
func SavePublic(p *Public) error {
	if err := writeJSONAtomic(paths.PublicStatusFile(), p); err != nil {
		return err
	}
	return readableByAll(paths.PublicStatusFile())
}

func LoadPublic() (*Public, error) {
	b, err := os.ReadFile(paths.PublicStatusFile())
	if err != nil {
		return nil, err
	}
	p := &Public{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, err
	}
	// An older service may still have written the full diagnostics.
	p.setStatus(p.Health, p.Update)
	return p, nil
}

// LockDataDir creates the data folder if need be and restricts it (see
// above). Installs made by older versions, where Users could read all of it,
// are tightened the first time the new service starts.
func LockDataDir() error {
	// (Looked at before anything is made in it: see claimDir, Windows.)
	if err := claimDataDir(paths.DataDir()); err != nil {
		return err
	}
	if err := os.MkdirAll(paths.AlertsDir(), 0o755); err != nil {
		return err
	}
	return lockDir(paths.DataDir(), paths.PublicDir())
}

// movedAsideMark is in the name a data folder moved aside is given (see
// claimDir, Windows): <data folder><movedAsideMark><when>.
const movedAsideMark = ".moved-aside-"

// MovedAside lists the data folders ABA moved aside on this computer,
// because someone other than an administrator had made them (Windows).
func MovedAside() []string {
	m, _ := filepath.Glob(paths.DataDir() + movedAsideMark + "*")
	return m
}
