package baits

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"time"
)

// A fake Firefox's saved logins: one list, which logins.json and logins.db
// both hold (Firefox keeps the same logins in both while it moves from one
// to the other), the same for the same fake person (a file planted again
// from the persona still agrees with the other), with times and form field
// names that vary the way a profile used for years does.

type ffLogin struct {
	origin, form          string // the site, and where its form sends (formActionOrigin / formSubmitURL)
	userField, passField  string
	guid                  string
	created, used, change int64 // ms since 1970
	modified              int64 // logins.db's local_modified
	timesUsed             int
}

// ffFields are form field names sites use.
var ffFields = [][2]string{{"username", "password"}, {"email", "password"}, {"login", "passwd"}, {"identifier", "Passwd"},
	{"user", "pass"}, {"login_email", "login_password"}, {"session[username_or_email]", "session[password]"}, {"", ""}}

// firefoxLogins: the fake person's logins, made once per Gen.
func (g *Gen) firefoxLogins() []ffLogin {
	if g.ffLogins != nil {
		return g.ffLogins
	}
	// Seeded by the persona: the same person, the same logins.
	keys := make([]string, 0, 8)
	per := g.Persona()
	for k := range per {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, per[k])
	}
	h.Write([]byte("firefox-logins"))
	sum := h.Sum(nil)
	r := rand.New(rand.NewPCG(binary.BigEndian.Uint64(sum[:8]), binary.BigEndian.Uint64(sum[8:16])))
	day := time.Now().UTC().Truncate(24 * time.Hour)

	type site struct{ origin, form string }
	sites := []site{{"https://accounts.google.com", "https://accounts.google.com"}, {"https://www.paypal.com", "https://www.paypal.com"},
		{"https://" + g.honeyHost("nas") + ":5001", "https://" + g.honeyHost("nas") + ":5001"}}
	for _, i := range r.Perm(len(baitSites))[:2+r.IntN(3)] {
		s := baitSites[i]
		form := s.login
		if j := strings.Index(form[len("https://"):], "/"); j >= 0 {
			form = form[:len("https://")+j]
		}
		if o := "https://" + s.host; o != sites[0].origin && o != sites[1].origin {
			sites = append(sites, site{o, form})
		}
	}
	for _, s := range sites {
		f := ffFields[r.IntN(len(ffFields))]
		created := day.Add(-time.Duration(20+r.IntN(1100))*24*time.Hour - time.Duration(r.Int64N(int64(24*time.Hour))))
		used := created.Add(time.Duration(r.Int64N(int64(day.Sub(created)))))
		change := created
		if r.IntN(3) == 0 {
			change = created.Add(time.Duration(r.Int64N(int64(used.Sub(created)) + 1)))
		}
		mod := used
		if change.After(mod) {
			mod = change
		}
		mod = mod.Add(time.Duration(r.IntN(900)) * time.Millisecond)
		form := s.form
		if f[0] == "" {
			form = "" // (saved from a dialog, not a form)
		}
		u := make([]byte, 16)
		for i := range u {
			u[i] = byte(r.Uint32())
		}
		u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80 // version 4
		x := fmt.Sprintf("%x", u)
		g.ffLogins = append(g.ffLogins, ffLogin{origin: s.origin, form: form, userField: f[0], passField: f[1],
			guid:    "{" + x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:] + "}",
			created: created.UnixMilli(), used: used.UnixMilli(), change: change.UnixMilli(), modified: mod.UnixMilli(),
			timesUsed: 1 + r.IntN(40)})
	}
	return g.ffLogins
}

// genFirefoxLogins is logins.json (Firefox's JSON store, version 3).
func genFirefoxLogins(g *Gen) []byte {
	enc := func() string { // an NSS-encrypted value: DER, key ID, IV, ciphertext
		return base64.StdEncoding.EncodeToString(append([]byte{0x30, 0x7a, 0x04, 0x10}, randBytes(118)...))
	}
	str := func(s string) string {
		if s == "" {
			return "null"
		}
		return `"` + s + `"`
	}
	var b strings.Builder
	ls := g.firefoxLogins()
	fmt.Fprintf(&b, `{"nextId":%d,"logins":[`, len(ls)+1)
	for i, l := range ls {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"hostname":"%s","httpRealm":null,"formSubmitURL":%s,"usernameField":"%s","passwordField":"%s","encryptedUsername":"%s","encryptedPassword":"%s","guid":"%s","encType":1,"timeCreated":%d,"timeLastUsed":%d,"timePasswordChanged":%d,"timesUsed":%d,"syncCounter":0,"everSynced":false,"encryptedUnknownFields":null}`,
			i+1, l.origin, str(l.form), l.userField, l.passField, enc(), enc(), l.guid, l.created, l.used, l.change, l.timesUsed)
	}
	b.WriteString(`],"potentiallyVulnerablePasswords":[],"dismissedBreachAlertsByLoginGUID":{},"version":3}`)
	return []byte(b.String())
}
