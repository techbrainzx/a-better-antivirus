package classify

// LetRunMark: a run you let go on (you answered its alert: Let it run,
// It's mine) has done something of another kind since, so it has an alert
// of its own that says so. Its bait reads never do: they're added to the
// alert you answered.
type LetRunMark struct {
	Alert string `json:"alert"` // the alert you answered
	// Kind: write (it changed a bait), delete (it deleted one), realData
	// (it read your real data, What), sends (it sent to a place stealers
	// send to, What), joined (it started a program ABA hadn't seen, What),
	// other (anything else).
	Kind string `json:"kind"`
	What string `json:"what,omitempty"`
}

// Words is the alert's reason for m, in English.
func (m *LetRunMark) Words() string {
	const lead = "You let this run a moment ago; "
	switch m.Kind {
	case "write":
		return lead + "it is now changing your files"
	case "delete":
		return lead + "it is now deleting your files"
	case "realData":
		if m.What != "" {
			return lead + "it is now reading your real data (" + m.What + ")"
		}
		return lead + "it is now reading your real data"
	case "sends":
		return lead + "it is now sending to " + m.What
	case "joined":
		return lead + "it has now started " + m.What + ", a program ABA hadn't seen"
	}
	return lead + "it is now doing something new"
}
