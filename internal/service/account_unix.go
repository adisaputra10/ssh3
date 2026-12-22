//go:build linux || darwin

package service

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// CanSwitchUser: hanya proses root yang bisa menjalankan sesi sebagai user lain.
func CanSwitchUser() bool { return os.Geteuid() == 0 }

// LookupAccount mencari user OS beserta grup dan shell-nya.
func LookupAccount(name string) (*Account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	ids, err3 := u.GroupIds()
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, fmt.Errorf("account %s cannot be read", name)
	}
	a := &Account{Name: u.Username, Home: u.HomeDir, Shell: loginShell(u.Username), UID: uint32(uid), GID: uint32(gid)}
	for _, id := range ids {
		if n, err := strconv.ParseUint(id, 10, 32); err == nil {
			a.Groups = append(a.Groups, uint32(n))
		}
	}
	return a, nil
}

// selfAccount: akun proses ini; nil bila tidak bisa dibaca (dipakai shell proses apa adanya).
func selfAccount() *Account {
	u, err := user.Current()
	if err != nil {
		return nil
	}
	a, err := LookupAccount(u.Username)
	if err != nil {
		return nil
	}
	return a
}

func loginShell(name string) string {
	if runtime.GOOS == "darwin" && name != "" && !strings.HasPrefix(name, "-") && !strings.ContainsRune(name, '/') {
		if out, err := exec.Command("dscl", ".", "-read", "/Users/"+name, "UserShell").Output(); err == nil {
			if _, sh, ok := strings.Cut(strings.TrimSpace(string(out)), "UserShell:"); ok {
				if sh = strings.TrimSpace(sh); sh != "" {
					return sh
				}
			}
		}
	}
	f, err := os.Open("/etc/passwd")
	if err == nil {
		defer f.Close()
		for sc := bufio.NewScanner(f); sc.Scan(); {
			if p := strings.Split(sc.Text(), ":"); len(p) == 7 && p[0] == name && p[6] != "" {
				return p[6]
			}
		}
	}
	return "/bin/sh"
}

func checkOwned(path string, uid uint32) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (sys.Uid != 0 && sys.Uid != uid) || st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("permissions on %s are too loose", path)
	}
	return nil
}

// runAs mengarahkan perintah ke akun: identitas, direktori, dan lingkungan bersih.
func runAs(c *exec.Cmd, a *Account) {
	path := "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
	if runtime.GOOS == "darwin" {
		path = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	}
	if a.UID == 0 {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
		if runtime.GOOS == "darwin" {
			path = "/opt/homebrew/sbin:/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
		}
	}
	c.Env = []string{"HOME=" + a.Home, "USER=" + a.Name, "LOGNAME=" + a.Name, "SHELL=" + a.Shell, "PATH=" + path}
	if lang := os.Getenv("LANG"); lang != "" {
		c.Env = append(c.Env, "LANG="+lang)
	}
	c.Dir = a.Home
	if st, err := os.Stat(a.Home); err != nil || !st.IsDir() {
		c.Dir = "/"
	}
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	if int(a.UID) != os.Geteuid() {
		c.SysProcAttr.Credential = &syscall.Credential{Uid: a.UID, Gid: a.GID, Groups: a.Groups}
	}
}

// loginShellCmd menjalankan shell akun sebagai login shell (argv0 diawali "-").
func loginShellCmd(c *exec.Cmd) { c.Args[0] = "-" + filepath.Base(c.Path) }
