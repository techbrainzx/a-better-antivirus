package alerts

// AddressSwap contains only the restoration notice's alert ID and the
// guard's observation at the time. The follow-up bait identifies a program
// that changed the bait, not necessarily the writer of the initial swap.
type AddressSwap struct {
	IncidentID  string `json:"incidentId"`
	Restoration string `json:"restoration"`
}

// Summary also serves as the allowlist for the guard's status codes.
func (s AddressSwap) Summary() string {
	switch s.Restoration {
	case "confirmed":
		return "ABA put the copied address back and checked it at that moment. Check the address again before sending."
	case "attempted":
		return "ABA tried to put the copied address back but could not confirm it. Check the address before sending."
	case "skipped-newer-copy":
		return "The clipboard changed again. ABA skipped restoration to leave the newer copy alone."
	case "gave-up":
		return "The address kept changing. ABA stopped trying to put it back. Check every address before sending."
	}
	return ""
}
