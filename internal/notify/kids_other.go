//go:build !darwin

package notify

// EndChildrenOnSignal: on Linux the popup is a systemd unit (stopping it
// ends everything in it); on Windows its dialog is its own window.
func EndChildrenOnSignal() {}
