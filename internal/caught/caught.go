// Package caught records the identity and scope of a catch
// for the background checks that follow an alert.
package caught

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Case captures process details before the engine releases the alert.
type Case struct {
	AlertID string
	Test    bool
	PID     uint32
	Image   string
	// CopyCommand: the caught program is a copy tool the system ships
	// (robocopy, tar, rsync), and this is the exact command it ran, as ABA
	// saw it. The report can then be calmer about it when ABA can't tell
	// what it took: an ordinary backup is far likelier than a stealer.
	CopyCommand string
	Tree        []uint32 // the caught process and what it started, as forensics found them
	Frozen      []uint32 // everything frozen for this alert
	BaitAt      time.Time
	// FrozenAt is when it was frozen (zero: not known). What the network
	// record saw it send after that is said as such: the freeze didn't
	// hold at once (docs/test-runs/2026-12-10-freeze-holds.md).
	FrozenAt time.Time
	// RanAgain: ABA saw it run code again after its freeze (and froze it
	// again), first at RanAgainAt (Windows: procinfo.RanAfterFreeze).
	RanAgain   bool
	RanAgainAt time.Time
	Wallet     string // the attacker's wallet address, when a clipper swapped one in
	// WalletNote says what Wallet is, when it isn't what a clipper swapped
	// in ("the wallet it mines for").
	WalletNote string
	Conns      []procinfo.Conn
	RunnerID   string // Account ID from the observation, never from a later occupant of the PID.
	User       config.UserInfo
	// BaitFiles are the bait files (path -> the bait's name), and Stores the
	// real stores: what's found is checked against both.
	BaitFiles map[string]string
	Stores    []baits.Store
	// NoBaitReads: whoever runs the background check must never open a bait (the CLI,
	// when the service didn't run it: its read would be an alert against ABA
	// itself). A copy of a bait is then recognised by its name only.
	NoBaitReads bool
	// Own are processes that are the genuine app of a store (pid -> store
	// ID): a real browser frozen for something else (a sweep it was part
	// of). Its opens of its own data are the browser at work, not a theft,
	// and aren't counted. (A browser a stealer started and ran its code in
	// is never in here: what that copy opened, it opened for the stealer.)
	Own map[uint32]string
	// Running are processes of a genuine browser that had been running as a
	// normal browser when something in it went through the fake profile
	// (pid -> its store's ID): it opens its own passwords and cookies all
	// the time, so its opens of them can't be told apart from the injected
	// code's. Those make the answer "can't tell" for that store, never
	// "read", and aren't dropped either. (A browser created suspended never
	// ran as one: everything it opened counts, and it's in neither map.)
	Running map[uint32]string
	// Blocked: ABA cut its network access when it froze it.
	Blocked bool
	// Exited: the program (PID) had exited before ABA looked: nothing is
	// asked about its PID, perhaps someone else's by now (its open files,
	// its memory). Start is when it started, from ABA's record of process
	// starts (zero if that isn't known).
	Exited bool
	Start  time.Time
	// Hijacked: the program is the one that put its code into the browser
	// you're using (HijackedName), whose store this is (its ID). That code
	// read inside the browser, whose own opens of its data and sends can't be
	// told apart from it: the store is "can't tell", and so is what left.
	Hijacked, HijackedName string
	// Gone: the program isn't running any more, and its PID may be
	// someone else's now ("Not mine" on an older alert): nothing running
	// under PID, Frozen or Tree is looked at (its open files, memory,
	// folder, start), only the records, up to Until (zero: now).
	Gone  bool
	Until time.Time
}
