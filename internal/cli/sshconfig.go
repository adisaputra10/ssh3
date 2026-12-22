package cli

// Sebagian ~/.ssh/config, supaya `ssh3.5 HOST` berperilaku seperti ssh (FR-102).

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

type sshHost struct{ hostName, user, port, identity, proxy string }

// lookupSSHConfig membaca ~/.ssh/config untuk alias; seperti ssh, nilai pertama yang cocok menang.
// Match dan Include tidak didukung.
func lookupSSHConfig(alias string) (h sshHost) {
	home, err := os.UserHomeDir()
	if err != nil {
		return h
	}
	b, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		return h
	}
	active := true // baris sebelum Host pertama berlaku untuk semua
	for _, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		i := strings.IndexAny(line, " \t=")
		if line == "" || line[0] == '#' || i < 0 {
			continue
		}
		key := strings.ToLower(line[:i])
		val := strings.Trim(strings.TrimLeft(line[i:], " \t="), `"`)
		switch key {
		case "host":
			active = matchHost(strings.Fields(val), alias)
			continue
		case "match":
			active = false
			continue
		}
		if !active {
			continue
		}
		set := func(p *string) {
			if *p == "" {
				*p = val
			}
		}
		switch key {
		case "hostname":
			set(&h.hostName)
		case "user":
			set(&h.user)
		case "port":
			set(&h.port)
		case "proxyjump", "proxycommand":
			set(&h.proxy)
		case "identityfile":
			if val == "~" {
				val = home
			} else if rest, ok := strings.CutPrefix(val, "~/"); ok {
				val = filepath.Join(home, rest)
			}
			set(&h.identity)
		}
	}
	if strings.EqualFold(h.proxy, "none") {
		h.proxy = ""
	}
	return h
}

func matchHost(patterns []string, alias string) bool {
	found := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		if ok, _ := path.Match(strings.TrimPrefix(p, "!"), alias); ok {
			if neg {
				return false
			}
			found = true
		}
	}
	return found
}
