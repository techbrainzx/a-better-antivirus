package classify

import "testing"

// Every kind of program against every kind of secret (see readers.go).
func TestStanceOfEveryReaderAndSecret(t *testing.T) {
	secrets := []string{SecretFiles, SecretDev, SecretBrowser, SecretChat, SecretWallet, SecretApp, ""}
	want := map[readerKind][]stance{
		//              files      dev        browser    chat       wallet     app        (none)
		readerNone:    {asBefore, asBefore, asBefore, asBefore, asBefore, asBefore, asBefore},
		readerEditor:  {itsJob, asBefore, never, never, never, asBefore, asBefore},
		readerBrowser: {plausible, asBefore, plausible, never, never, asBefore, asBefore},
		readerChat:    {odd, odd, never, never, never, odd, asBefore},
		readerSync:    {itsJob, itsJob, asBefore, asBefore, asBefore, asBefore, asBefore},
		readerBackup:  {itsJob, itsJob, itsJob, itsJob, itsJob, itsJob, asBefore},
	}
	for k, row := range want {
		for i, s := range secrets {
			if got := stanceOf(k, s); got != row[i] {
				t.Errorf("reader kind %d, secret %q: got %d, want %d", k, s, got, row[i])
			}
			if got := excused(k, s); got != (row[i] == itsJob || row[i] == plausible) {
				t.Errorf("reader kind %d, secret %q: excused %v", k, s, got)
			}
		}
	}
}

func TestSecretOfTheCatalogsCategories(t *testing.T) {
	for _, c := range []struct{ category, id, want string }{
		{"Files", "desktop-passwords", SecretFiles},
		{"Files", "seed-phrase", SecretFiles},
		{"Credentials", "aws", SecretDev},
		{"Credentials", "ssh-backup", SecretDev},
		{"Browsers", "chrome-profile", SecretBrowser},
		{"Browsers", "brave", SecretBrowser},
		{"Wallets", "metamask", SecretWallet},
		{"Wallets", "exodus", SecretWallet},
		{"Apps", "discord", SecretChat},
		{"Apps", "telegram", SecretChat},
		{"Apps", "filezilla", SecretApp},
		{"Custom", "custom-1", ""}, // a file you added may be anything
		{"", "x", ""},
	} {
		if got := SecretOf(c.category, c.id); got != c.want {
			t.Errorf("%s/%s: got %q, want %q", c.category, c.id, got, c.want)
		}
	}
	if SweepGroup(SecretDev) != SweepGroup(SecretFiles) || SweepGroup(SecretWallet) == SweepGroup(SecretChat) ||
		SweepGroup(SecretBrowser) == SweepGroup(SecretFiles) {
		t.Error("your own files are one group; each app's kind of data its own")
	}
}
