package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// addOnLook decides about the login keychain read by the part of a coding
// agent's own app that runs add-on code (oa.Real.AddOnHost: VS Code's Code
// Helper (Plugin); classify.KeychainFinal). The re-check of 97db89cf: the
// full keychain pass let an extension copy the keychain file unseen; the
// coding-agent scope made every start of VS Code a critical alert. Between
// the two: the daily allowance any other program has (budget.go). Its
// first secret today (counted with the rest of the agent's own, v being
// the agent-scoped verdict: lineageOf) is let go, a line in the log, no
// alert; the same one again too; a second, different secret the same day
// (or the week's limit) is held, "Was this you?", with Unfreeze once.
// "" lets it go (a line in the log), "look" lets it go and puts it in the
// history quietly (its first look at that secret today: the second look at
// 87488894, LATER-3, "let go and noted" means seen afterwards); otherwise
// why it is held (oa.Real.Budget).
//
// On the Mac re-check's starts (r-service.log 02:50, 03:17, 03:41) Code
// Helper (Plugin) opened only login.keychain-db, once per start, and no
// other secret: a normal start is its one look, quiet.
func (e *Engine) addOnLook(cls *classify.Classifier, v classify.Verdict, oa *detect.Access, image string) string {
	at := readTime(oa)
	line := e.lineageOf(cls, v, oa.PID, readerCT(e.Ops, oa), image, e.verifyRunning(oa.PID, image), oa.UserID)
	u := budgetStoreUnit(oa.Real, at)
	prog := e.progID(oa.PID, image)
	_, before, allowed := e.budget.note(line.key, prog, u)
	allowed = allowed && e.budget.usable(line.key, prog, u, v.Session.PID != 0)
	oa.Real.Lineage, oa.Real.Who = line.key, line.who
	if allowed || !budgetOver(before, u) {
		if !allowed && e.addOnFirstToday(line.key, u.key, at) {
			// (Let go and noted: a quiet warning in the history, no
			// notification, as a developer key's one look. Once a day per
			// secret: every later start's open is a line in the log.)
			e.Ops.Logf("%s (pid %d) read %s (%s): part of %s that runs add-ons, its one look today (%s): noted in the history, quietly", image, oa.PID, oa.Path, oa.Real.Name, oa.Real.AddOnHost, line.who)
			return "look"
		}
		e.Ops.Logf("%s (pid %d) read %s (%s): part of %s that runs add-ons, its one look today (%s): noted quietly", image, oa.PID, oa.Path, oa.Real.Name, oa.Real.AddOnHost, line.who)
		return ""
	}
	var names, units []string
	for _, b := range before {
		names, units = append(names, b.name), append(units, b.key)
	}
	oa.Real.BudgetRead, oa.Real.BudgetTool, oa.Real.BudgetUnits, oa.Real.BudgetProg = append(names, oa.Real.Name), toolViewer, append(units, u.key), prog
	return fmt.Sprintf("%s (part of %s that runs add-ons) read %s %s, then %s", baseName(image), oa.Real.AddOnHost, strings.Join(names, ", "), budgetWhen(before, u.at), oa.Real.Name)
}

// addOnFirstToday: the add-on host of lineage line hasn't had its look at
// unit put in the history in the last day (and now has). In memory: after
// a restart, one more quiet entry.
func (e *Engine) addOnFirstToday(line, unit string, at time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.addOnTold == nil || len(e.addOnTold) > 512 {
		e.addOnTold = map[string]time.Time{}
	}
	k := line + "\x00" + unit
	if t, ok := e.addOnTold[k]; ok && at.Sub(t) < 24*time.Hour && !at.Before(t) {
		return false
	}
	e.addOnTold[k] = at
	return true
}
