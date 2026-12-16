package firstseen

import "github.com/vulnix0x4/a-better-antivirus/internal/safefile"

// Mark is the file at path's identity and change journal number, reached
// the safe way (attributes only, no link followed, never waiting on an
// oplock). false: it can't be read, or its drive keeps no change journal
// (its times alone could be put back).
func Mark(path string) (string, bool) {
	st, skip := safefile.Stat(path)
	if skip != "" {
		return "", false
	}
	k := st.Key()
	return k, k != ""
}
