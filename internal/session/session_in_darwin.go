package session

// LaunchWithInputIn: only the person at the screen has a session to show
// anything in.
func LaunchWithInputIn(sessionID uint32, exe string, input []byte, args ...string) error {
	_, err := LaunchWithInput(exe, input, args...)
	return err
}

// LaunchPopupIn is LaunchPopup for one session: the person at the screen's.
func LaunchPopupIn(sessionID uint32, exe string, input []byte, args ...string) (*Popup, error) {
	ps, err := popupAtConsole(sessionID, exe, input, args...)
	if len(ps) == 0 {
		return nil, err
	}
	return ps[0], err
}
