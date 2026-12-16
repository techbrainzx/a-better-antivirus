package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/classify"

// "This is my scanner" at the day's allowance.
//
// A virus scanner typed at a terminal reads a second secret within a
// second, and the allowance (budget.go) holds it there, long before its
// reads add up to a sweep. A hold is the catch the person sees, so it is
// where "This is my scanner" has to be offered (trust/scanner.go), for a
// program that qualifies in every other way. The hold's verdict keeps only
// some of the marks of the verdict it was held from; what the offer asks of
// the rest, it asks here, of that verdict, and keeps the answer on the
// hold (BudgetMark.Plain).

// markHeldFrom notes on v, when the allowance has just held it (v.Budget
// new against before), whether before had nothing but its reads against
// it.
func markHeldFrom(v *classify.Verdict, before classify.Verdict) {
	if v.Budget == nil || v.Budget == before.Budget {
		return
	}
	v.Budget.Plain = !before.ScannerDoubt()
}
