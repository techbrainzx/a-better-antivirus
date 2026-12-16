//go:build linux || darwin

package people

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// noPerson is what an install says when it can't tell whose files to protect.
const noPerson = "couldn't tell whose files to protect: run it with sudo from that person's account, or name them with ABA_USER=<name>"

// pickUser goes through the ways of knowing who the person is, in order
// (see current_<os>.go), and returns the first that names a person.
func pickUser(ids ...func() string) (*user.User, error) {
	if name := cleanName(os.Getenv("ABA_USER")); name != "" {
		u, err := lookupUser(name)
		if err != nil {
			return nil, fmt.Errorf("ABA_USER=%s: %w", name, err)
		}
		return u, nil
	}
	for _, id := range ids {
		v := id()
		if v == "" || v == "0" {
			continue
		}
		if u, err := lookupUser(v); err == nil && u.Uid != "0" {
			return u, nil
		}
	}
	if os.Geteuid() != 0 {
		if u, err := user.Current(); err == nil {
			return u, nil
		}
	}
	return nil, errors.New(noPerson)
}

// sessionPerson is the account that signed in to the login session this
// process was started from (see outermostPerson).
func sessionPerson() string {
	return outermostPerson(uint32(os.Getpid()), procinfo.ParentPID, func(p uint32) (string, bool) {
		id, err := procinfo.UserID(p)
		return id, err == nil
	}, func(id string) bool { return !procinfo.ServiceAccount(id) })
}

func env(name string) func() string { return func() string { return os.Getenv(name) } }

func current() (config.UserInfo, error) {
	u, err := pickUser(order()...)
	if err != nil {
		return config.UserInfo{}, err
	}
	if u.Uid == "0" {
		return config.UserInfo{}, errors.New(noPerson)
	}
	return infoFor(u)
}

func lookup(id string) (config.UserInfo, error) {
	u, err := lookupUser(id)
	if err != nil {
		return config.UserInfo{}, err
	}
	return infoFor(u)
}

func infoFor(u *user.User) (config.UserInfo, error) {
	home := u.HomeDir
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		return config.UserInfo{}, fmt.Errorf("%s has no home folder (%s)", u.Username, home)
	}
	info := folders(filepath.Clean(home), u.Uid)
	info.SID, info.Name = u.Uid, u.Username
	return info, nil
}

// lookupUser finds an account by name or numeric ID: in the system's own
// lookup, and failing that through getent (accounts from a directory service
// aren't always in the file the first one reads).
func lookupUser(nameOrID string) (*user.User, error) {
	if _, err := strconv.Atoi(nameOrID); err == nil {
		if u, err := user.LookupId(nameOrID); err == nil {
			return u, nil
		}
	} else if u, err := user.Lookup(nameOrID); err == nil {
		return u, nil
	}
	for _, getent := range []string{"/usr/bin/getent", "/bin/getent"} {
		out, err := exec.Command(getent, "passwd", nameOrID).Output()
		if err != nil {
			continue
		}
		f := strings.Split(strings.TrimSpace(string(out)), ":") // name:x:uid:gid:gecos:home:shell
		if len(f) >= 6 {
			return &user.User{Username: f[0], Uid: f[2], Gid: f[3], Name: f[4], HomeDir: f[5]}, nil
		}
	}
	return nil, fmt.Errorf("no such account")
}

// ownerOfPath walks up from p's folder to the first folder that is its
// owner's home folder. Only folders' details are read (never p itself).
func ownerOfPath(p string) string {
	if !filepath.IsAbs(p) {
		return ""
	}
	for d := filepath.Dir(filepath.Clean(p)); d != "/" && d != "."; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid == 0 {
			continue
		}
		id := strconv.FormatUint(uint64(st.Uid), 10)
		if u, err := lookupUser(id); err == nil && clean(u.HomeDir) == d {
			return id
		}
	}
	return ""
}

func byName(name string) (config.UserInfo, error) {
	u, err := lookupUser(name)
	if err != nil {
		return config.UserInfo{}, fmt.Errorf("%s: %w", name, err)
	}
	return infoFor(u)
}
