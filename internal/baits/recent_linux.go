package baits

// Recent files on Linux desktops. A file you open is added to a list: GTK
// apps and GNOME (and KDE too) keep ~/.local/share/recently-used.xbel, KDE
// also keeps a shortcut file per document in ~/.local/share/RecentDocuments.
// Search tools, assistants and "recent" panels read those lists, and then
// open what they name: a bait you looked at yourself would keep tripping.
// ABA takes baits out of both, the way it removes .lnk shortcuts on Windows.

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

func xbelFile(u config.UserInfo) string {
	if u.LocalAppData == "" {
		return ""
	}
	return filepath.Join(u.LocalAppData, "recently-used.xbel")
}

func kdeRecentDir(u config.UserInfo) string {
	if u.LocalAppData == "" {
		return ""
	}
	return filepath.Join(u.LocalAppData, "RecentDocuments")
}

// readPlain reads an ordinary file of at most max bytes, not through a link
// at its own name, and never a device or a pipe whatever folder links lead
// to: the name is looked at without being opened (O_PATH) first, and only an
// ordinary file is then opened, through that very handle.
func readPlain(p string, max int64) ([]byte, os.FileInfo, error) {
	h, err := unix.Open(p, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var st unix.Stat_t
	err = unix.Fstat(h, &st)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > max {
		unix.Close(h)
		return nil, nil, errors.New("not an ordinary file of a sensible size")
	}
	fd, err := unix.Open("/proc/self/fd/"+strconv.Itoa(h), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	unix.Close(h)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	return b, fi, err
}

// fileURLPath is the local path a file:// URL names ("" for anything else).
func fileURLPath(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") {
		return ""
	}
	return u.Path
}

var bookmarkRE = regexp.MustCompile(`(?s)[ \t]*<bookmark\b[^>]*?\bhref="([^"]*)"[^>]*?(?:/>|>.*?</bookmark>)[ \t]*\r?\n?`)

// xbelWithout is the list b without the entries for files want has, and how
// many were taken out.
func xbelWithout(b []byte, want map[string]bool) ([]byte, int) {
	n := 0
	out := bookmarkRE.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := bookmarkRE.FindSubmatch(m)
		href := strings.NewReplacer("&amp;", "&", "&quot;", `"`, "&apos;", "'", "&lt;", "<", "&gt;", ">").Replace(string(sub[1]))
		if p := fileURLPath(href); p != "" && want[paths.Key(p)] {
			n++
			return nil
		}
		return m
	})
	return out, n
}

// xbelHits lists the files want has that the list b names.
func xbelHits(b []byte, want map[string]bool) ([]string, int) {
	var out []string
	for _, m := range bookmarkRE.FindAllSubmatch(b, -1) {
		href := strings.NewReplacer("&amp;", "&", "&quot;", `"`, "&apos;", "'", "&lt;", "<", "&gt;", ">").Replace(string(m[1]))
		if p := fileURLPath(href); p != "" && want[paths.Key(p)] {
			out = append(out, p)
		}
	}
	return out, len(out)
}

// kdeTarget is the file a KDE RecentDocuments entry points at.
func kdeTarget(b []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && (k == "URL" || k == "URL[$e]") {
			if p := fileURLPath(v); p != "" {
				return p
			}
			if filepath.IsAbs(v) {
				return v
			}
		}
	}
	return ""
}

func wanted(baitPaths map[string]string) map[string]bool {
	want := map[string]bool{}
	for p := range baitPaths {
		want[paths.Key(p)] = true
	}
	return want
}

// RecentToBaits lists the entries in the desktop's recent-files lists that
// point at baits (an entry of recently-used.xbel is named by the list, with
// the bait after it).
func RecentToBaits(u config.UserInfo, baitPaths map[string]string) (hits []string) {
	want := wanted(baitPaths)
	// Read with the rights of whoever the lists belong to (see asOwner): ABA
	// is root here, the folders are theirs to point anywhere.
	if x := xbelFile(u); x != "" {
		asOwner(x, func() {
			if b, _, err := readPlain(x, 64<<20); err == nil {
				out, _ := xbelHits(b, want)
				for _, p := range out {
					hits = append(hits, x+": "+p)
				}
			}
		})
	}
	if d := kdeRecentDir(u); d != "" {
		asOwner(d, func() {
			entries, err := os.ReadDir(d)
			if err != nil {
				return
			}
			for _, e := range entries {
				p := filepath.Join(d, e.Name())
				if b, _, err := readPlain(p, 1<<20); err == nil && want[paths.Key(kdeTarget(b))] {
					hits = append(hits, p)
				}
			}
		})
	}
	return hits
}

// CleanRecent takes baits out of the desktop's recent-files lists, with
// the person's own rights (the lists are theirs: see asPerson). It returns
// what it changed.
func CleanRecent(u config.UserInfo, baitPaths map[string]string) (removed []string) {
	want := wanted(baitPaths)
	if x := xbelFile(u); x != "" {
		asPerson(u, x, func() {
			b, fi, err := readPlain(x, 64<<20)
			if err != nil {
				return
			}
			out, n := xbelWithout(b, want)
			if n == 0 {
				return
			}
			tmp := filepath.Join(filepath.Dir(x), ".recently-used.xbel.aba")
			os.Remove(tmp)
			f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm())
			if err != nil {
				return
			}
			_, err = f.Write(out)
			if e := f.Close(); err == nil {
				err = e
			}
			// A desktop app may have added to the list meanwhile (GTK rewrites
			// it whole): put ours in place only if the list is still what was
			// read, else leave it for the next check.
			if now, _, e := readPlain(x, 64<<20); err == nil && (e != nil || !bytes.Equal(now, b)) {
				err = errors.New("the list changed meanwhile")
			}
			if err != nil || os.Rename(tmp, x) != nil {
				os.Remove(tmp)
				return
			}
			for i := 0; i < n; i++ {
				removed = append(removed, x)
			}
		})
	}
	if d := kdeRecentDir(u); d != "" {
		asPerson(u, d, func() {
			entries, err := os.ReadDir(d)
			if err != nil {
				return
			}
			for _, e := range entries {
				p := filepath.Join(d, e.Name())
				if b, _, err := readPlain(p, 1<<20); err == nil && want[paths.Key(kdeTarget(b))] && os.Remove(p) == nil {
					removed = append(removed, p)
				}
			}
		})
	}
	return removed
}
