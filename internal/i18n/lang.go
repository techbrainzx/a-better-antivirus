// Package i18n holds the languages ABA speaks besides English.
package i18n

import "strings"

// Languages are the ones ABA has words for, English first. A tag is what
// the page and the catalogs use ("pt-BR": Brazilian Portuguese, also for
// other kinds of Portuguese).
var Languages = []string{"en", "es", "pt-BR", "fr", "de", "ru", "uk", "tr", "pl"}

// Supported reports whether lang is one of Languages, exactly.
func Supported(lang string) bool {
	for _, l := range Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Match picks the language for a list of the system's preferred languages,
// most preferred first ("es-MX", "pt_PT.UTF-8", "de-CH", "en-US"): the first
// one ABA has, else English. Anything that isn't a language tag counts for
// nothing.
func Match(prefs []string) string {
	for _, p := range prefs {
		if l := match(p); l != "" {
			return l
		}
	}
	return "en"
}

func match(tag string) string {
	tag = strings.TrimSpace(tag)
	if i := strings.IndexAny(tag, ".@"); i >= 0 { // "de_DE.UTF-8", "fr_FR@euro"
		tag = tag[:i]
	}
	tag = strings.ToLower(strings.ReplaceAll(tag, "_", "-"))
	// Skip a malformed preference as a whole. A valid language at the
	// start of a broken tag mustn't hide the next preference.
	for part := range strings.SplitSeq(tag, "-") {
		if len(part) == 0 || len(part) > 8 {
			return ""
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return ""
			}
		}
	}
	base, _, _ := strings.Cut(tag, "-")
	switch base {
	case "en":
		return "en"
	case "es":
		return "es"
	case "pt":
		return "pt-BR"
	case "fr":
		return "fr"
	case "de":
		return "de"
	case "ru":
		return "ru"
	case "uk":
		return "uk"
	case "tr":
		return "tr"
	case "pl":
		return "pl"
	}
	return ""
}

// Norm is lang if it's one ABA has, else English. For what came from
// outside (a request, a file): it's never used as anything but a key.
func Norm(lang string) string {
	if Supported(lang) {
		return lang
	}
	return "en"
}
