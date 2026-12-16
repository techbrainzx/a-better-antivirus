package provenance

// Who made a program on macOS: its code signature, the way Gatekeeper sees
// it. Read with Apple's own codesign tool (the same checks the Security
// framework makes, without cgo), and kept per file until the file changes.
//
// What counts as vouched for (Valid):
//
//   - Apple's own code ("Software Signing"): Signer "Apple".
//   - A Developer ID signature, which Apple issues to identified developers
//     and revokes for malware: Signer "Name (TEAMID)".
//   - An app from the Mac App Store, which Apple re-signs.
//
// Not vouched for: no signature, an ad-hoc one (anyone can make one; that's
// what every program built on a Mac gets by default, and what macOS stealers
// almost always have), a development signature (only for the developer's own
// Macs), or a signature that doesn't match the file.

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// AppleSigner is Signer for Apple's own code.
const AppleSigner = "Apple"

type cached struct {
	key string
	r   Result
	at  time.Time
}

var (
	cacheMu sync.Mutex
	cache   = map[string]cached{}
	// One check per file at a time: several bait opens by one program arrive
	// together.
	inFlight = map[string]*sync.Mutex{}
)

// fileKey changes whenever the file at path is replaced or modified.
func fileKey(path string) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return strings.Join([]string{itoa(uint64(st.Dev)), itoa(st.Ino), itoa(uint64(st.Size)), itoa(uint64(st.Mtimespec.Nano())), itoa(uint64(st.Ctimespec.Nano()))}, ":"), true
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// Verify says who made the program at path.
func Verify(path string) Result {
	if path == "" {
		return Result{Error: "no file"}
	}
	key, ok := fileKey(path)
	if !ok {
		return Result{Error: "the file is gone"}
	}
	cacheMu.Lock()
	if c, hit := cache[path]; hit && c.key == key && time.Since(c.at) < 30*time.Minute {
		cacheMu.Unlock()
		return withRevocation(c.r, path, key)
	}
	m := inFlight[path]
	if m == nil {
		m = &sync.Mutex{}
		inFlight[path] = m
	}
	cacheMu.Unlock()

	m.Lock()
	defer m.Unlock()
	cacheMu.Lock()
	if c, hit := cache[path]; hit && c.key == key {
		cacheMu.Unlock()
		return withRevocation(c.r, path, key)
	}
	cacheMu.Unlock()

	r, checked := check(path)
	if checked != key {
		// (What was checked isn't the file now at that name, or couldn't be
		// tied to it: told, but not kept.)
		return withRevocation(r, path, key)
	}
	cacheMu.Lock()
	if len(cache) > 2048 {
		cache = map[string]cached{}
	}
	cache[path] = cached{key: key, r: r, at: time.Now()}
	cacheMu.Unlock()
	keepCode(r, path, key)
	return withRevocation(r, path, key)
}

// statKey is fileKey of an open file.
func statKey(f *os.File) string {
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return strings.Join([]string{itoa(uint64(st.Dev)), itoa(st.Ino), itoa(uint64(st.Size)), itoa(uint64(st.Mtimespec.Nano())), itoa(uint64(st.Ctimespec.Nano()))}, ":")
}

// Kernel code-signing flags, as Endpoint Security reports them.
const (
	csValid = 0x1 // CS_VALID: the code matches its signature
	csAdhoc = 0x2 // CS_ADHOC: signed by nobody
)

// Note records what the kernel said about the program at path when it ran
// (Endpoint Security reports it with every event). The kernel checked the
// signature as it mapped the code, so two answers can be taken from it
// straight away, sparing a codesign run while a stealer is reading: Apple's
// own code ("platform binaries", such as every tool a script goes through),
// and code that nobody signed (ad hoc, or not matching its signature). A
// developer's signature is still looked at in full, for the developer's name.
//
// What the kernel says is about the code running, not about the file now at
// its name (which may be another one: see running_darwin.go). So Apple's
// own is only kept for a file where only root can have put it; what counts
// against a program is kept anyway (it only ever makes a file at that name
// less trusted).
func Note(path string, csFlags uint32, platform bool) {
	if path == "" {
		return
	}
	var r Result
	switch {
	case platform && csFlags&csValid != 0:
		r = Result{Signed: true, Valid: true, Signer: AppleSigner}
	case csFlags&csAdhoc != 0:
		r = Result{Error: "ad-hoc signature (no developer)"}
	case csFlags&csValid == 0:
		r = Result{Error: "no valid signature"}
	default:
		return
	}
	key, ok := fileKey(path)
	if !ok {
		return
	}
	cacheMu.Lock()
	c, hit := cache[path]
	cacheMu.Unlock()
	if hit && c.key == key {
		return
	}
	if r.Valid {
		if ok, _ := rootOnly(path); !ok {
			return
		}
	}
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if c, hit := cache[path]; hit && c.key == key {
		return
	}
	cache[path] = cached{key: key, r: r, at: time.Now()}
}

// afterOpen and betweenLooks, when set, run after the file is opened and
// between reading its signature and checking it (tests: a file or folder
// swapped in between).
var afterOpen, betweenLooks func(path string)

// rootOnly is RootOnly (tests: a folder where they can write).
var rootOnly = RootOnly

// codesignInfo is what `codesign -dv` says about a file.
type codesignInfo struct {
	unsigned   bool
	adhoc      bool
	authority  []string // leaf first
	teamID     string
	identifier string
	cdhashes   []string // lower-case hex (CDHash and each CandidateCDHash)
	cdhash     string   // the CDHash line's: the one codesign checks by
	arch       string   // which processor's code that is, in a universal program ("" one only)
	leaf       string   // the SHA-1 of the signing certificate (DER), lower-case hex
	// slices: in a universal program, each processor's code and its
	// CDHash, as codesign reads it (every one is checked: see verifyAll).
	slices []archHash
}

// archHash is one processor's code in a universal program.
type archHash struct{ arch, cdhash string }

func parseCodesign(out string) codesignInfo {
	var ci codesignInfo
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case strings.Contains(line, "code object is not signed at all"):
			ci.unsigned = true
		case !ok:
		case k == "Signature" && v == "adhoc":
			ci.adhoc = true
		case k == "Authority":
			ci.authority = append(ci.authority, v)
		case k == "TeamIdentifier" && v != "not set":
			ci.teamID = v
		case k == "Identifier":
			ci.identifier = v
		case k == "CDHash", strings.HasPrefix(k, "CandidateCDHash "):
			h := strings.ToLower(strings.TrimSpace(v))
			if k == "CDHash" {
				ci.cdhash = h
			}
			if h != "" && !hasString(ci.cdhashes, h) {
				ci.cdhashes = append(ci.cdhashes, h)
			}
		}
	}
	return ci
}


// What a signature must be to count, by the kind its first certificate's
// name says it is: the names are only text (anyone can make a certificate
// with any name), so the check requires the chain Apple issues for that
// kind, in macOS's own requirement language. These are the terms Apple puts
// in its own and developers' apps' designated requirements (codesign -d -r-
// on Calculator, Keynote, Chrome).
const (
	// Apple's own code: Apple's own chain ("anchor apple").
	reqApple = "anchor apple"
	// A Mac App Store app: Apple's chain, and the App Store's certificate.
	reqAppStore = "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists"
	// Developer ID: Apple's chain through the Developer ID authority, and a
	// Developer ID Application certificate.
	reqDeveloperID = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
	// Anything else: at least a certificate Apple issued (a development
	// one, say), or its name isn't shown at all.
	reqAppleIssued = "anchor apple generic"
)

// notAppleIssued is verifyCode's word for a signature that doesn't come
// from the chain Apple issues for its kind.
const notAppleIssued = "not issued by Apple"

// requirementFor is what the signature ci describes must satisfy.
func requirementFor(ci codesignInfo) string {
	if len(ci.authority) == 0 {
		return reqAppleIssued
	}
	switch leaf := ci.authority[0]; {
	case leaf == "Software Signing" || leaf == "macOS Software Signing":
		return reqApple
	case leaf == "Apple Mac OS Application Signing":
		return reqAppStore
	case strings.HasPrefix(leaf, "Developer ID Application: "):
		return reqDeveloperID
	}
	return reqAppleIssued
}

// judgeSignature turns codesign's description (and whether the signature
// matches the file and the chain Apple issues for its kind) into a Result.
func judgeSignature(ci codesignInfo, verified bool, verifyErr string) Result {
	switch {
	case ci.unsigned:
		return Result{}
	case ci.adhoc || len(ci.authority) == 0:
		// "Signed" by nobody: a hash of itself, which anyone can make.
		return Result{Error: "ad-hoc signature (no developer)"}
	case !verified && verifyErr == notAppleIssued:
		// A certificate anyone could have made, under any name: no name
		// from it is shown, nor taken for anyone's.
		return Result{Signed: true, Error: "signed with a certificate Apple didn't issue"}
	}
	leaf := ci.authority[0]
	r := Result{Signed: true, ID: ci.identifier, cdhashes: strings.Join(ci.cdhashes, " "), team: ci.teamID}
	switch {
	case (leaf == "Software Signing" || leaf == "macOS Software Signing") && len(ci.authority) > 1 && ci.authority[len(ci.authority)-1] == "Apple Root CA":
		// (macOS 26 calls it "macOS Software Signing".)
		r.Signer = AppleSigner
	case leaf == "Apple Mac OS Application Signing":
		r.Signer = "Mac App Store app"
		if ci.teamID != "" {
			r.Signer += " (" + ci.teamID + ")"
		}
	case strings.HasPrefix(leaf, "Developer ID Application: "):
		r.Signer = strings.TrimPrefix(leaf, "Developer ID Application: ")
	case strings.HasPrefix(leaf, "Apple Development: "), strings.HasPrefix(leaf, "Mac Developer: "),
		strings.HasPrefix(leaf, "Apple Distribution: "), strings.HasPrefix(leaf, "3rd Party Mac Developer Application: "):
		r.Signer = leaf
		r.Error = "a development signature, which only works on the developer's own Macs"
		return r
	default:
		r.Signer = leaf
		r.Error = "signed by an authority macOS doesn't trust for programs (" + leaf + ")"
		return r
	}
	if !verified {
		r.Error = "the signature doesn't match the file"
		if verifyErr != "" {
			r.Error += " (" + verifyErr + ")"
		}
		return r
	}
	r.Valid = true
	return r
}

// check says who made the program at path, and the fileKey of the file
// that was checked ("" if what codesign checked can't be tied to one file).
//
// codesign looks at the file by its name, twice: once to read the
// signature, once to check it. Whatever is at that name in between (a
// folder on the way swapped and swapped back leaves the file untouched),
// the answer is tied to one file:
//
//   - The check requires the very code and certificate the first look read
//     (pinned): its fingerprint (CDHash) and its signing certificate's own
//     hash. Another file in between fails it.
//   - The file is opened once, first, and its fingerprints read from that
//     open file (codeDirectoryHashes): the answer is for it only if what
//     codesign checked carries one of them.
func check(path string) (Result, string) {
	r, key := checkOnce(path)
	if r.Unchecked == UncheckedChanged {
		// (Once more: an update being copied in settles; a swap kept up
		// for both looks stays Unknown, not vouched for.)
		r, key = checkOnce(path)
	}
	return r, key
}

// changedFile, changedApp: what was checked can't be tied to what is
// there. Unknown, but not for a reason that says nothing about the file
// (not NotItsDoing).
var (
	changedFile = Result{Signed: true, Unknown: true, Unchecked: UncheckedChanged, Error: "the file changed while it was checked"}
	changedApp  = Result{Signed: true, Unknown: true, Unchecked: UncheckedChanged, Error: "the app changed while it was checked"}
)

func checkOnce(path string) (Result, string) {
	before := folders(path)
	f, err := os.Open(path)
	if err != nil {
		return Result{Error: "the file is gone"}, ""
	}
	defer f.Close()
	key := statKey(f)
	own, ownErr := codeSlices(f)
	if afterOpen != nil {
		afterOpen(path)
	}
	dir, err := os.MkdirTemp("", "aba-cs-")
	if err != nil {
		return Result{Signed: true, Unknown: true, Unchecked: UncheckedSlow, Error: "couldn't check it just then"}, ""
	}
	defer os.RemoveAll(dir)
	ci := readSignature(context.Background(), path, dir)
	switch {
	case ci.unsigned && ownErr == nil && signedSlice(own), !ci.unsigned && len(ci.authority) == 0 && (ownErr != nil || !hasString(flat(own), ci.cdhash)):
		// (What was read isn't this file: it has a signature codesign
		// didn't see, or codesign saw code it doesn't have.)
		return changedFile, ""
	case ci.unsigned || ci.adhoc || len(ci.authority) == 0:
		return judgeSignature(ci, false, ""), key
	}
	if betweenLooks != nil {
		betweenLooks(path)
	}
	if _, ok := pinned(ci); !ok {
		return changedFile, ""
	}
	verified, msg := verifyAll(context.Background(), path, ci, nil)
	if verified && (ownErr != nil || !covered(own, ci)) || msg == changedWords {
		return changedFile, ""
	}
	if !verified && msg == notAppleIssued {
		if msg = whyNot(path, ci); msg == changedWords || before == "" || folders(path) != before {
			// (A certificate Apple didn't issue is said only of the file
			// still at that name, by the same folders.)
			return changedFile, ""
		}
	}
	return judgeSignature(ci, verified, msg), key
}

const changedWords = "it changed while it was checked"

// whyNot tells a failed pinned check apart: the chain Apple issues for its
// kind isn't there (notAppleIssued), or what was checked wasn't what was
// read.
func whyNot(path string, ci codesignInfo) string {
	for _, a := range sliceArchs(ci) {
		if ok, _ := verifyCode(path, requirementFor(ci), a); !ok {
			return notAppleIssued
		}
	}
	return changedWords
}

// sliceArchs are the processors whose code a check of ci covers: each one
// of a universal program, or "" (the only one).
func sliceArchs(ci codesignInfo) []string {
	if len(ci.slices) == 0 {
		return []string{""}
	}
	out := make([]string, 0, len(ci.slices))
	for _, s := range ci.slices {
		out = append(out, s.arch)
	}
	return out
}

// verifyAll is the pinned check (see pinned) of every processor's code in
// the program at path: each slice of a universal one by its own CDHash,
// under the requirement for ci's kind and the very certificate ci was read
// with. A program with code for two processors is only what both are: one
// half real and the other anyone's (it runs when that half is asked for)
// fails. extra: codesign's further options (a bundle's --deep).
func verifyAll(ctx context.Context, path string, ci codesignInfo, extra []string) (bool, string) {
	if len(ci.slices) == 0 {
		req, ok := pinned(ci)
		if !ok {
			return false, changedWords
		}
		return verifyCodeCtx(ctx, path, req, "", extra...)
	}
	for _, s := range ci.slices {
		req, ok := pinnedTo(ci, s.cdhash)
		if !ok {
			return false, changedWords
		}
		if ok, msg := verifyCodeCtx(ctx, path, req, s.arch, extra...); !ok {
			return false, msg
		}
	}
	return true, ""
}

// covered: every processor's code in the opened file (own, slice by
// slice) is code the check covered, one for one: a slice codesign didn't
// see, or saw as other code, isn't.
func covered(own [][]string, ci codesignInfo) bool {
	want := []string{ci.cdhash}
	if len(ci.slices) > 0 {
		want = want[:0]
		for _, s := range ci.slices {
			want = append(want, s.cdhash)
		}
	}
	if len(own) != len(want) {
		return false
	}
	used := make([]bool, len(want))
	for _, hs := range own {
		found := false
		for i, w := range want {
			if !used[i] && hasString(hs, w) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// flat is every fingerprint in slices.
func flat(slices [][]string) []string {
	var out []string
	for _, hs := range slices {
		out = append(out, hs...)
	}
	return out
}

// signedSlice: one of the slices carries a signature.
func signedSlice(slices [][]string) bool {
	for _, hs := range slices {
		if len(hs) > 0 {
			return true
		}
	}
	return false
}

// readSignature is what codesign -dv says about the code at path (with its
// fingerprints: --verbose=3), and the hash of its signing certificate (the
// same look writes the certificates into dir). For a program with code for
// several kinds of processor, that is the one this Mac runs, and arch says
// which: checking it then checks that one (codesign --verify would check all
// of them, whose fingerprints differ).
func readSignature(ctx context.Context, path, dir string) codesignInfo {
	look := func(args ...string) string {
		var out bytes.Buffer
		cmd := exec.CommandContext(ctx, "/usr/bin/codesign", append(append([]string{"-dv", "--verbose=3"}, args...), path)...)
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.Run()
		return out.String()
	}
	out := look("--extract-certificates=" + filepath.Join(dir, "c"))
	ci := parseCodesign(out)
	if der, err := os.ReadFile(filepath.Join(dir, "c0")); err == nil && len(ci.authority) > 0 {
		sum := sha1.Sum(der)
		ci.leaf = hex.EncodeToString(sum[:])
	}
	archs := universalArchs(out)
	if len(archs) < 2 || ci.cdhash == "" {
		return ci
	}
	// Every processor's code, each by its own CDHash: all are checked.
	for _, a := range archs {
		h := parseCodesign(look("--arch", a)).cdhash
		if !hexFingerprint(h) {
			ci.cdhash = "" // (one couldn't be read: nothing is pinned)
			return ci
		}
		ci.slices = append(ci.slices, archHash{a, h})
		if h == ci.cdhash {
			ci.arch = a
		}
	}
	if ci.arch == "" {
		ci.cdhash = "" // (which one this Mac runs couldn't be told: not pinned)
	}
	return ci
}

// universalArchs are the kinds of processor a universal program has code
// for, from codesign's Format line ("Mach-O universal (x86_64 arm64e)", or
// for an app "app bundle with Mach-O universal (…)").
func universalArchs(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Format=") {
			continue
		}
		if _, rest, ok := strings.Cut(line, "Mach-O universal ("); ok {
			rest, _, _ = strings.Cut(rest, ")")
			return strings.Fields(rest)
		}
		return nil
	}
	return nil
}

// pinned is what the signature ci describes must satisfy (requirementFor),
// and that it be the very code and certificate ci was read from: its
// fingerprint (cdhash) and its signing certificate (Apple's requirement
// language: "certificate leaf = H" with the certificate's SHA-1, which
// names one certificate exactly, and so its name and team too). Not ok:
// either couldn't be read, so nothing can be pinned.
func pinned(ci codesignInfo) (string, bool) { return pinnedTo(ci, ci.cdhash) }

// pinnedTo is pinned for the code whose CDHash is cdhash (one processor's,
// in a universal program), with ci's certificate.
func pinnedTo(ci codesignInfo, cdhash string) (string, bool) {
	if !hexFingerprint(cdhash) || !hexFingerprint(ci.leaf) {
		return "", false
	}
	return requirementFor(ci) + ` and cdhash H"` + cdhash + `" and certificate leaf = H"` + ci.leaf + `"`, true
}

// hexFingerprint: a CDHash or certificate SHA-1 as hex (20 bytes).
func hexFingerprint(h string) bool {
	if len(h) != 40 {
		return false
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// verifyCode checks that the program at path (and the bundle it's in)
// matches its signature, with codesign's strict rules, and says why not.
//
// One strict rule is about Finder information left on a folder, not about
// code: an app copied out of a disk image whose folders carry it (Google
// Chrome's own) fails it, though every file still matches the signature and
// Gatekeeper opens it. When that's codesign's only complaint, the check is
// made again without the strict rules: a changed or added file still fails.
//
// req is the requirement it must also satisfy (see requirementFor): a
// signature that doesn't is notAppleIssued.
func verifyCode(path, req, arch string, extra ...string) (bool, string) {
	return verifyCodeCtx(context.Background(), path, req, arch, extra...)
}

// verifyCodeCtx is verifyCode, given up when ctx ends.
func verifyCodeCtx(ctx context.Context, path, req, arch string, extra ...string) (bool, string) {
	args := append([]string{"--verify"}, extra...)
	args = append(args, "-R="+req)
	if arch != "" {
		args = append(args, "--arch", arch)
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", append(append([]string{"--strict"}, args...), path)...).CombinedOutput()
	if err != nil && finderDetritus(string(out)) {
		out, err = exec.CommandContext(ctx, "/usr/bin/codesign", append(args, path)...).CombinedOutput()
	}
	return err == nil, verifyWords(string(out), err)
}

// verifyWords is why codesign --verify failed, in its own last words, or
// notAppleIssued when only the requirement wasn't met (its exit status 3).
func verifyWords(out string, err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 3 || strings.Contains(out, "failed to satisfy specified code requirement") {
		return notAppleIssued
	}
	msg := strings.TrimSpace(out)
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

// finderDetritus reports whether codesign's complaint is only Finder
// information or a resource fork ("detritus"), on the program or a bundle
// inside it.
func finderDetritus(out string) bool {
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "", strings.HasPrefix(line, "In subcomponent: "):
		case strings.HasSuffix(line, "resource fork, Finder information, or similar detritus not allowed"):
		default:
			return false
		}
	}
	return strings.Contains(out, "detritus not allowed")
}

// RootOnly reports whether only root can have put the file at path there or
// changed it: it, and every folder above it, belongs to root and can't be
// written by anyone else. /Applications isn't such a folder: on a Mac, every
// administrator account (usually the first person's own) may write to it
// without asking. why says what lets someone else in.
func RootOnly(path string) (ok bool, why string) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return false, "not a full path"
	}
	cur := "/"
	for _, part := range strings.Split(strings.Trim(filepath.Dir(path), "/"), "/") {
		cur = filepath.Join(cur, part)
		if w := writable(cur); w != "" {
			return false, w
		}
	}
	if w := writable(path); w != "" {
		return false, w
	}
	return true, ""
}

// writable says why p could be changed by someone other than root ("" if it
// can't). The wheel group (0) is root's own.
func writable(p string) string {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return p + " doesn't exist"
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if st.Uid != 0 {
			return p + " is a link that isn't root's"
		}
		return ""
	}
	switch {
	case st.Uid != 0:
		return p + " doesn't belong to root"
	case st.Mode&0o002 != 0 && st.Mode&unix.S_ISVTX == 0:
		return "anyone can write to " + p
	case st.Mode&0o020 != 0 && st.Gid != 0:
		return "a group other than root's can write to " + p
	}
	return ""
}

// VerifyBundle checks an app bundle's signature against every file in it
// (codesign --deep --strict): a bundle any file of which was changed,
// added or taken away since its developer signed it fails. Never cached:
// the bundle's own folder doesn't change when a file deep inside it does.
func VerifyBundle(path string) Result {
	r := verifyBundleOnce(path)
	if r.Unchecked == UncheckedChanged {
		r = verifyBundleOnce(path)
	}
	return r
}

func verifyBundleOnce(path string) Result {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	before := folders(path)
	dir, err := os.MkdirTemp("", "aba-cs-")
	if err != nil {
		return Result{Signed: true, Unknown: true, Unchecked: UncheckedSlow, Error: "couldn't check it just then"}
	}
	defer os.RemoveAll(dir)
	ci := readSignature(ctx, path, dir)
	if ci.unsigned || ci.adhoc || len(ci.authority) == 0 {
		return judgeSignature(ci, false, "")
	}
	if betweenLooks != nil {
		betweenLooks(path)
	}
	if _, ok := pinned(ci); !ok {
		return changedApp
	}
	// (Every processor's code of its main program, each pinned, with
	// every file of the bundle: see verifyAll.)
	verified, msg := verifyAll(ctx, path, ci, []string{"--deep"})
	if ctx.Err() != nil {
		return Result{Signed: true, Unknown: true, Unchecked: UncheckedSlow, Error: "checking it took too long"}
	}
	if before == "" || folders(path) != before {
		// (The app, or a folder on the way to it, was another one by the
		// end: what was checked can't be told apart from what is there.)
		return changedApp
	}
	if !verified && msg == notAppleIssued {
		if msg = whyNot(path, ci); msg == changedWords {
			return changedApp
		}
	}
	if msg == changedWords {
		return changedApp
	}
	return judgeSignature(ci, verified, msg)
}

// folders is the identity of path and of every folder on the way to it
// ("" if one can't be looked at): another one swapped in for any of them
// changes it.
func folders(path string) string {
	var b strings.Builder
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if unix.Lstat(p, &st) != nil {
			return ""
		}
		b.WriteString(itoa(uint64(st.Dev)) + ":" + itoa(st.Ino) + "/")
		if p == "/" || p == "." {
			return b.String()
		}
	}
}
