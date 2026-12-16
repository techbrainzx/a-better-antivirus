package classify

import (
	"path/filepath"
	"strings"
)

// FixedArgs reports whether image is a tool that reads, compares, copies or
// packs files and runs no code of anyone else's in itself (no scripts, no
// plug-ins, no extensions it loads): the command line it shows is the one
// it was started with, as nothing in it can rewrite it. (An interpreter, a
// shell, an editor with a scripting language, awk, sqlite3 or openssl can.)
// What it starts is another process, judged as itself.
func FixedArgs(image string) bool {
	return image != "" && fixedArgsTools[toolName(strings.ToLower(filepath.Base(image)))]
}

var fixedArgsTools = set(
	"cat", "tac", "head", "tail", "less", "more", "nl", "od", "xxd", "hexdump", "strings", "wc", "cut", "sort", "uniq", "paste",
	"split", "tee", "diff", "cmp", "grep", "egrep", "fgrep", "rg", "sed", "jq", "base64", "base32",
	"md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum", "cksum",
	"cp", "mv", "dd", "install", "rsync", "tar", "bsdtar", "cpio", "gzip", "bzip2", "xz", "zstd", "lz4", "zip")
