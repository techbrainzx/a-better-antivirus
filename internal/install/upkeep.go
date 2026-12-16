package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Bait upkeep the command line asks for (aba bait add, remove, rename,
// replant) is done by the service while it runs: ABA's own program is let
// go reading a bait only as the service itself (the engine's SelfPID), so
// an `aba` command is judged like any program (round 2, 2026-12-14). With
// the service stopped nothing watches the baits, and the command does it
// itself.

// Upkeep operations.
const (
	UpkeepSync    = "sync"    // plant and remove to match the configuration
	UpkeepCatalog = "catalog" // switch on a catalog bait (Arg), then sync
	UpkeepRename  = "rename"  // pick new names (RenameBaits)
	UpkeepReplant = "replant" // plant one again with fresh content (Arg)
)

// upkeepWait is how long the command line waits for the service.
const upkeepWait = 3 * time.Minute

// upkeepKeep is how long an ask stays on the record: one never done (the
// service stopped meanwhile) is dropped after it, one done after the
// command line read it or after it.
const upkeepKeep = 10 * time.Minute

// Upkeep does op (with arg) the way that never opens a bait as anything
// but the service: asks the service when it runs, else does it here.
func Upkeep(op, arg string) (string, error) {
	if st, err := svcctl.Status(); err != nil || st != svcctl.Running {
		cfg, err := config.LoadConfig()
		if err != nil {
			return "", err
		}
		return DoUpkeep(cfg, op, arg)
	}
	var b [8]byte
	rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	ask := config.UpkeepAsk{ID: id, Op: op, Arg: arg, Asked: time.Now()}
	if err := config.UpdateState(func(st *config.State) error {
		st.Upkeep = append(pruneUpkeep(st.Upkeep, time.Now()), ask)
		return nil
	}); err != nil {
		return "", err
	}
	if err := Reload(); err != nil {
		return "", err
	}
	for end := time.Now().Add(upkeepWait); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		var got *config.UpkeepAsk
		config.UpdateState(func(st *config.State) error {
			for i, a := range st.Upkeep {
				if a.ID == id && !a.Done.IsZero() {
					c := a
					got = &c
					st.Upkeep = append(st.Upkeep[:i:i], st.Upkeep[i+1:]...)
					return nil
				}
			}
			return errUnchanged
		})
		if got != nil {
			if got.Err != "" {
				return got.Said, errors.New(got.Err)
			}
			return got.Said, nil
		}
	}
	return "", fmt.Errorf("the service didn't do it within %s: see aba status and the service log", upkeepWait)
}

// errUnchanged leaves the state file as it was (UpdateState writes nothing).
var errUnchanged = errors.New("unchanged")

// DoUpkeep does op on cfg here: the service, or the command line with the
// service stopped.
func DoUpkeep(cfg *config.Config, op, arg string) (string, error) {
	switch op {
	case UpkeepSync:
		return SyncBaits(cfg)
	case UpkeepCatalog:
		if err := AddCatalogBait(cfg, arg); err != nil {
			return "", err
		}
		return SyncBaits(cfg)
	case UpkeepRename:
		return RenameBaits(cfg)
	case UpkeepReplant:
		return ReplantBait(cfg, arg)
	}
	return "", fmt.Errorf("no bait upkeep %q", op)
}

// TakeUpkeep returns the asks not done yet, for the service.
func TakeUpkeep() []config.UpkeepAsk {
	var out []config.UpkeepAsk
	config.UpdateState(func(st *config.State) error {
		now := time.Now()
		kept := pruneUpkeep(st.Upkeep, now)
		for _, a := range kept {
			if a.Done.IsZero() {
				out = append(out, a)
			}
		}
		if len(kept) == len(st.Upkeep) {
			return errUnchanged
		}
		st.Upkeep = kept
		return nil
	})
	return out
}

// UpkeepDone records what came of ask (the service).
func UpkeepDone(ask config.UpkeepAsk, said string, err error) error {
	return config.UpdateState(func(st *config.State) error {
		for i := range st.Upkeep {
			if st.Upkeep[i].ID == ask.ID {
				st.Upkeep[i].Done, st.Upkeep[i].Said = time.Now(), said
				if err != nil {
					st.Upkeep[i].Err = err.Error()
				}
			}
		}
		return nil
	})
}

// pruneUpkeep drops the asks older than upkeepKeep.
func pruneUpkeep(asks []config.UpkeepAsk, now time.Time) []config.UpkeepAsk {
	var kept []config.UpkeepAsk
	for _, a := range asks {
		if now.Sub(a.Asked) < upkeepKeep {
			kept = append(kept, a)
		}
	}
	return kept
}
