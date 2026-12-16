package provenance

import (
	"encoding/hex"
	"path"
	"strings"
)

// A signature on an OSTree commit does not vouch for a writable checkout.
// Only look for an independently installed copy of that exact commit, then
// compare the file we already examined to the corresponding committed file.
// This is evidence for an alert, never Result.Valid or a reason to let it go.
type flatpakObject struct {
	commit, ref, file string
}

func flatpakObjectOf(id, file string) (flatpakObject, bool) {
	const mark = "/.local/share/flatpak/app/"
	home, app, ok := strings.Cut(file, mark)
	if !ok || home == "" || !path.IsAbs(file) || file != path.Clean(file) || strings.ContainsAny(file, "\x00\r\n") {
		return flatpakObject{}, false
	}
	parts := strings.SplitN(app, "/", 6)
	if len(parts) != 6 || parts[0] != id || parts[4] != "files" || len(parts[3]) != 64 {
		return flatpakObject{}, false
	}
	for _, label := range parts[:3] {
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
				return flatpakObject{}, false
			}
		}
	}
	if _, err := hex.DecodeString(parts[3]); err != nil || strings.ToLower(parts[3]) != parts[3] {
		return flatpakObject{}, false
	}
	return flatpakObject{parts[3], "app/" + strings.Join(parts[:3], "/"), "/files/" + parts[5]}, true
}

// ostree show prints detached ostree.gpgsigs as a GVariant array of byte
// arrays. Accept one complete signature only. Unsupported encodings and
// multiple signatures leave the evidence unset. gpgv verifies the bytes.
func flatpakSignature(s string) []byte {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[[byte ") || !strings.HasSuffix(s, "]]") || len(s) > 128<<10 {
		return nil
	}
	var sig []byte
	for _, token := range strings.Split(s[len("[[byte "):len(s)-2], ", ") {
		if len(token) != 4 || !strings.HasPrefix(token, "0x") {
			return nil
		}
		b, err := hex.DecodeString(token[2:])
		if err != nil {
			return nil
		}
		sig = append(sig, b[0])
	}
	return sig
}

func flatpakMatches(o flatpakObject, observed string, show func(string) string, verify func([]byte) bool, hashFile func(string) string) bool {
	if len(observed) != 64 || strings.TrimSpace(show("--print-metadata-key=xa.ref")) != "'"+o.ref+"'" {
		return false
	}
	sig := flatpakSignature(show("--print-detached-metadata-key=ostree.gpgsigs"))
	return len(sig) > 0 && verify(sig) && strings.EqualFold(hashFile(o.file), observed)
}

// The verifier must both exit successfully and report an unexpired good
// signature from the dedicated system keyring. Do not parse human messages.
func validFlatpakSignature(status string) bool {
	good, valid := 0, 0
	for _, line := range strings.Split(status, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch fields[1] {
		case "GOODSIG":
			good++
		case "VALIDSIG":
			valid++
		case "BADSIG", "ERRSIG", "NO_PUBKEY", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "KEYEXPIRED", "SIGEXPIRED", "FAILURE":
			return false
		}
	}
	return good == 1 && valid == 1
}
