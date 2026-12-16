package i18n

import "testing"

func TestPreferredLanguages(t *testing.T) {
	for _, c := range []struct{ tag, want string }{
		{"fr_CA.UTF-8", "fr"}, {" PT-pt@euro ", "pt-BR"}, {"uk-UA", "uk"}, {"es-419", "es"}, {"de-DE-u-co-phonebk", "de"},
		{"es-", "pl"}, {"fr--CA", "pl"}, {"en-US,es", "pl"}, {"ru-bad tag", "pl"}, {"tr-123456789", "pl"},
	} {
		if got := Match([]string{c.tag, "pl"}); got != c.want {
			t.Errorf("Match(%q, pl)=%s, want %s", c.tag, got, c.want)
		}
	}
}
