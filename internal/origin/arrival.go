package origin

// How a caught file got onto this computer, as far as the computer can
// honestly say: its own download stamp; else the archive it came out of
// (only when the link is solid) and that archive's stamp; else the stamp
// of the downloaded program that started it. Every step names only what
// a file or ABA's own record says. Nothing here goes on the internet.

import (
	"regexp"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
)

// Arrival is how a file got here. Every field is a fact read from this
// computer; what isn't known is left empty and Why says why not.
type Arrival struct {
	// File is the file it's about: the program, or the script it ran.
	File string `json:"file"`
	// Appeared is when the file was made on this computer (its birth
	// time: a download's finish, an unpack, a copy). Zero: not known.
	Appeared time.Time `json:"appeared,omitzero"`
	// Mark is the download stamp that says where it came from: its own,
	// the archive's (From "archive") or its starter's (From "starter").
	Mark *Origin `json:"mark,omitempty"`
	From string  `json:"from,omitempty"` // self | archive | starter
	// Archive is the archive it came out of (a path, or a name alone when
	// only its name is known), Link how ABA knows (see the Link* values),
	// Unpacker the program that unpacked it, when known (a file name).
	Archive  string `json:"archive,omitempty"`
	Link     string `json:"link,omitempty"`
	Unpacker string `json:"unpacker,omitempty"`
	// Starter is the downloaded program that started it (From "starter").
	Starter string `json:"starter,omitempty"`
	// Why says why the place it came from isn't known (the Why* values);
	// "" when Mark names one.
	Why string `json:"why,omitempty"`
}

// How ABA knows it came out of the archive.
const (
	LinkStamp  = "stamp"  // its own stamp names the archive (File Explorer)
	LinkListed = "listed" // the archive next to it lists a file of its name and size
	LinkTool   = "tool"   // an archive program opened the archive and started it from there
	LinkFolder = "folder" // it's in the folder unpacking that archive made (named after it), made after it
	LinkVolume = "volume" // it ran from a disk image mounted on this Mac
)

// Why a place isn't known.
const (
	WhyNone   = "none"   // the file has no download stamp
	WhyLocal  = "local"  // Windows: its stamp says this PC, the local network or a trusted site
	WhySystem = "system" // it's part of the operating system
	WhyUnread = "unread" // ABA couldn't look at the file (gone, too slow)
)

// Looker reads what Trace needs from the computer. The engine's reads
// files the safe way (no links, baits never opened, bounded in time);
// tests give made-up ones.
type Looker interface {
	// Mark is a file's download stamp (nil: none) and, on Windows, its
	// zone (-1: no stamp).
	Mark(path string) (*Origin, int)
	// Born is when a file was made here (zero: not known).
	Born(path string) time.Time
	// Names lists a folder's file names (at most a few hundred).
	Names(dir string) []string
	// Size is a file's size (-1: not a plain file, or not known).
	Size(path string) int64
	// Lists reports whether the zip at path lists a file named name of
	// size bytes (anywhere in it).
	Lists(zip, name string, size int64) bool
}

// Step is one program in what started the caught one, nearest first.
type Step struct {
	Image, CommandLine string
	Exited             bool
}

// maxZips: zips next to it looked into, at most.
const maxZips = 8

// Trace works out how file got here. own and zone are its own stamp and
// zone (as read with Looker.Mark); chain is what started it, nearest
// first.
func Trace(file string, own *Origin, zone int, chain []Step, l Looker) *Arrival {
	a := &Arrival{File: file, Appeared: l.Born(file)}
	if own == nil && zone < 0 {
		// macOS: a program in an app keeps the stamp on the app itself.
		if i := strings.Index(file, ".app/Contents/"); i > 0 {
			own, zone = l.Mark(file[:i+4])
		}
	}
	if own != nil && ownName(own) {
		// Its own stamp names the site: that's the answer. File
		// Explorer's stamp may name the archive too.
		a.Mark, a.From = own, "self"
		if ap := own.ArchivePath(); ap != "" {
			a.Archive, a.Link, a.Unpacker = ap, LinkStamp, "explorer.exe"
		}
		return a
	}
	if own != nil {
		if ap := own.ArchivePath(); ap != "" {
			// (Explorer's stamp: the archive's path, maybe no site: the
			// archive's own stamp has it, when it's still there)
			a.Archive, a.Link, a.Unpacker = ap, LinkStamp, "explorer.exe"
		}
	}
	if a.Archive == "" {
		a.Archive, a.Link, a.Unpacker = archiveOf(file, chain, l)
		// A disk image: the image file mounted there keeps the stamp.
		if im, ok := l.(Imager); ok && a.Link == LinkVolume {
			if img := im.ImageOf("/Volumes/" + a.Archive); absPath(img) {
				a.Archive = img
			}
		}
	}
	if absPath(a.Archive) {
		if m, _ := l.Mark(a.Archive); m != nil {
			a.Mark, a.From = m, "archive"
			return a
		}
	}
	if own != nil {
		// A stamp with no site in it (WinRAR keeps only the zone since
		// 7.10; mail apps; Telegram): from the internet, no more.
		a.Mark, a.From = own, "self"
		return a
	}
	// What started it: a downloaded installer that put it here and ran it.
	for _, st := range chain {
		if st.Exited || st.Image == "" || Unpacker(st.Image) != "" {
			continue
		}
		if m, _ := l.Mark(st.Image); m != nil && ownName(m) {
			a.Mark, a.From, a.Starter = m, "starter", st.Image
			return a
		}
		break // (only the nearest living program: further up is a guess)
	}
	switch {
	case zone >= 0 && zone < 3:
		a.Why = WhyLocal
	default:
		a.Why = WhyNone
	}
	return a
}

// ownName: the stamp names where (a site, or a page).
func ownName(o *Origin) bool { return o != nil && (Web(o.URL) || Web(o.Referrer)) }

// archiveOf finds the archive file came out of, only when the link is
// solid: an archive program in what started it opened that archive; the
// folder it runs from is File Explorer's for one archive; the folder it's
// in is named after an archive next to that folder and was made after
// it; a zip in the same folder lists a file of its name and size.
func archiveOf(file string, chain []Step, l Looker) (archive, link, unpacker string) {
	sep := sepOf(file)
	dir, name := splitPath(file, sep)
	// An archive program started it: it opened the archive (its command
	// line names one) and ran this from inside it.
	for i, st := range chain {
		if i > 1 || st.Exited {
			break
		}
		if Unpacker(st.Image) == "" {
			continue
		}
		if ap := archiveArg(st.CommandLine); ap != "" {
			return ap, LinkTool, base(st.Image)
		}
		break
	}
	// File Explorer opens a program inside a zip from Temp\Temp1_<zip name>\.
	for _, part := range strings.Split(dir, sep) {
		if m := explorerTemp.FindStringSubmatch(part); m != nil && IsArchive(m[1]) {
			return m[1], LinkFolder, "explorer.exe"
		}
	}
	// macOS: a disk image mounted under /Volumes.
	if sep == "/" && strings.HasPrefix(file, "/Volumes/") {
		if v, _, ok := strings.Cut(strings.TrimPrefix(file, "/Volumes/"), "/"); ok && v != "" {
			return v, LinkVolume, ""
		}
	}
	born := l.Born(file)
	size := l.Size(file)
	// The folder unpacking made: "setup\" (or "setup\setup\bin\") next to
	// setup.zip, made after the zip arrived. A zip must also list the file.
	d := dir
	for up := 0; up < 3 && d != "" && d != sep; up++ {
		parent, folder := splitPath(d, sep)
		if parent == "" || folder == "" {
			break
		}
		for _, n := range l.Names(parent) {
			if !IsArchive(n) || !strings.EqualFold(stem(n), folder) {
				continue
			}
			ap := parent + sep + n
			ab := l.Born(ap)
			if ab.IsZero() || born.IsZero() || born.Before(ab) {
				continue
			}
			if strings.HasSuffix(strings.ToLower(n), ".zip") && size >= 0 && !l.Lists(ap, name, size) {
				continue
			}
			return ap, LinkFolder, ""
		}
		d = parent
	}
	// A zip in the same folder that lists it (unpacked "here").
	if size >= 0 {
		tried := 0
		for _, n := range l.Names(dir) {
			if !strings.HasSuffix(strings.ToLower(n), ".zip") || tried >= maxZips {
				continue
			}
			tried++
			ap := dir + sep + n
			if ab := l.Born(ap); !ab.IsZero() && !born.IsZero() && born.Before(ab) {
				continue
			}
			if l.Lists(ap, name, size) {
				return ap, LinkListed, ""
			}
		}
	}
	return "", "", ""
}

// archiveArg is the archive an archive program's command line names, ""
// none (or more than one: then which isn't known).
func archiveArg(cmd string) string {
	var found string
	for _, a := range cmdline.Args(cmd) {
		if absPath(a) && IsArchive(a) {
			if found != "" && !strings.EqualFold(found, a) {
				return ""
			}
			found = a
		}
	}
	return found
}

// explorerTemp is the folder File Explorer runs a program in a zip from.
var explorerTemp = regexp.MustCompile(`^(?i:temp)\d{1,3}_(.+)$`)

// absPath: a whole path, Windows' or Unix's.
func absPath(p string) bool {
	return len(p) > 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "/")
}

func sepOf(p string) string {
	if strings.Contains(p, `\`) {
		return `\`
	}
	return "/"
}

func splitPath(p, sep string) (dir, name string) {
	i := strings.LastIndex(p, sep)
	if i < 0 {
		return "", p
	}
	if i == 0 {
		return sep, p[1:]
	}
	return p[:i], p[i+1:]
}

func base(p string) string { _, n := splitPath(p, sepOf(p)); return n }

// stem is an archive's name without its ending ("setup" for setup.tar.gz).
func stem(n string) string {
	l := strings.ToLower(n)
	for _, e := range []string{".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"} {
		if strings.HasSuffix(l, e) {
			return n[:len(n)-len(e)]
		}
	}
	if i := strings.LastIndexByte(n, '.'); i > 0 {
		return n[:i]
	}
	return n
}

// Unpacker names the archive program a file is ("7-Zip"), "" when it
// isn't one.
func Unpacker(image string) string {
	switch strings.ToLower(base(image)) {
	case "7zfm.exe", "7zg.exe", "7z.exe", "7za.exe", "7zz":
		return "7-Zip"
	case "winrar.exe", "rar.exe", "unrar.exe", "unrar":
		return "WinRAR"
	case "peazip.exe", "peazip":
		return "PeaZip"
	case "bandizip.exe", "bz.exe":
		return "Bandizip"
	case "nanazip.exe", "nanazipg.exe":
		return "NanaZip"
	case "winzip64.exe", "winzip32.exe", "winzip.exe":
		return "WinZip"
	case "archive utility", "archiveutility":
		return "Archive Utility"
	case "the unarchiver", "unar":
		return "The Unarchiver"
	case "file-roller":
		return "File Roller"
	case "ark":
		return "Ark"
	case "unzip", "bsdtar", "tar":
		return base(image)
	}
	return ""
}
