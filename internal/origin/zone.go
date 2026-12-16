package origin

import (
	"strconv"
	"strings"
)

// Windows' download mark (the Zone.Identifier stream) is plain text,
// written by whatever saved the file, so it's read as a stranger's text:
// only the keys ABA knows, every value cleaned and bounded. Read here on
// every system, so its tests run everywhere.

const maxZone = 8 << 10

// zoneFields reads a Zone.Identifier stream: the zone (-1: none given)
// and the two addresses.
func zoneFields(s string) (zone int, host, ref string) {
	zone = -1
	if len(s) > maxZone {
		s = s[:maxZone]
	}
	for _, line := range strings.Split(strings.TrimPrefix(s, string(rune(0xfeff))), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "zoneid":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 && n <= 4 {
				zone = n
			}
		case "hosturl":
			if v = clean(v); useful(v) {
				host = v
			}
		case "referrerurl":
			if v = clean(v); useful(v) {
				ref = v
			}
		}
	}
	return zone, host, ref
}

func parseZone(path, s string) *Origin {
	zone, host, ref := zoneFields(s)
	// Only the internet zones count (3 Internet, 4 Restricted): files from
	// this PC or the local network are not "downloaded".
	if zone < 3 {
		return nil
	}
	return &Origin{File: path, URL: host, Referrer: ref}
}

// FromZone reads a Zone.Identifier stream's contents (data, as read by
// someone else: package safefile reads it through the file's own handle)
// as the download mark of path. Nil: no mark, or not an internet one.
func FromZone(path string, data []byte) *Origin {
	if len(data) == 0 {
		return nil
	}
	return parseZone(path, string(data))
}

// ZoneOf is the zone a Zone.Identifier stream gives (-1: no stream, or no
// zone in it): 0 this computer, 1 the local network, 2 a trusted site, 3
// the internet, 4 a restricted site.
func ZoneOf(data []byte) int {
	if len(data) == 0 {
		return -1
	}
	z, _, _ := zoneFields(string(data))
	return z
}
