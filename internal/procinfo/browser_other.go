//go:build !windows

package procinfo

// Browser is Windows only for now: elsewhere ABA judges a browser going
// through a fake profile the way it always has.
func Browser(pid uint32, image string) (*BrowserInstance, error) { return nil, ErrUnsupported }

// InjectAccess: see the Windows version.
const InjectAccess = 0

// Holder is another process holding a handle to a process (Windows only).
type Holder struct {
	PID    uint32
	Target uint32
	Access uint32
}

// HandleHolders is Windows only.
func HandleHolders(targets []uint32, mask uint32) ([]Holder, error) { return nil, ErrUnsupported }
