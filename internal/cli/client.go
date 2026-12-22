package cli

// Pengaturan klien: identitas bawaan dan relay, agar `ssh3 NAMA` cukup.

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/adisaputra10/ssh3/internal/pinstore"
	"github.com/adisaputra10/ssh3/internal/relay/control"
)

type clientConfig struct {
	Relay   string `yaml:"relay"`
	RelayCA string `yaml:"relay-ca"`
	// Catatan perintah di sisi klien (mati secara bawaan): lihat clientlog.go.
	Log     *bool  `yaml:"log"`
	LogDir  string `yaml:"log-dir"`
	LogDays int    `yaml:"log-days"`
}

// loadClientConfig membaca client.yaml di samping berkas pin; tidak ada = kosong.
func loadClientConfig(pinsPath string) (c clientConfig, err error) {
	path := filepath.Join(filepath.Dir(pinsPath), "client.yaml")
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, usagef("config %s: %v", path, err)
	}
	if c.RelayCA != "" && !filepath.IsAbs(c.RelayCA) {
		c.RelayCA = filepath.Join(filepath.Dir(path), c.RelayCA)
	}
	if c.LogDir != "" && !filepath.IsAbs(c.LogDir) {
		c.LogDir = filepath.Join(filepath.Dir(path), c.LogDir)
	}
	if c.LogDays < 0 {
		return c, usagef("config %s: log-days must be at least 1", path)
	}
	return c, nil
}

// knownNode: nama yang pernah di-pin tanpa port selalu lewat relay; tidak perlu menunggu DNS.
func knownNode(pinsPath, target string) bool {
	pins, err := pinstore.Open(pinsPath)
	if err != nil {
		return false
	}
	e, ok := pins.Get(target)
	return ok && e.Proto == "ssh35" && !strings.Contains(target, ":")
}

// isNodeName: target bukan alamat (bukan IP, host:port, alias ssh config, atau nama DNS), jadi
// dianggap nama node atau Device ID di relay.
func isNodeName(ctx context.Context, target string) bool {
	if control.IsDeviceID(target) {
		return true
	}
	if !control.ValidName(target) || net.ParseIP(target) != nil || lookupSSHConfig(target).hostName != "" {
		return false
	}
	cx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(cx, target)
	return err != nil
}

type agentConfig struct {
	Relay   string
	RelayCA string
	HostKey string
}

// agentSettings mengambil relay dan kunci dari bagian agent config daemon, supaya `ls` jalan di
// mesin agent. Config yang tidak ada atau tidak terbaca dianggap kosong.
func agentSettings(path string) (c agentConfig) {
	b, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	var conf struct {
		Agent map[string]any `yaml:"agent"`
	}
	if yaml.Unmarshal(b, &conf) != nil {
		return c
	}
	get := func(key string) string {
		v, _ := conf.Agent[key].(string)
		return v
	}
	file := func(key string) string {
		v := get(key)
		if v != "" && !filepath.IsAbs(v) {
			v = filepath.Join(filepath.Dir(path), v)
		}
		return v
	}
	return agentConfig{Relay: get("relay"), RelayCA: file("relay-ca"), HostKey: file("host-key")}
}

// findNode memilih tujuan di relay untuk sebuah nama: node yang sudah di-pin, lalu nama node atau
// hostname pada daftar relay, lalu nama yang tidak dikenal DNS. Kosong = sambungan langsung.
func findNode(ctx context.Context, o connectOpts, cc clientConfig, target string) (string, error) {
	name := strings.ToLower(target)
	if control.IsDeviceID(name) {
		return name, nil
	}
	// Alamat (IP, FQDN, host:port), localhost, dan alias ssh config selalu langsung.
	if !control.ValidName(name) || strings.Contains(name, ".") || name == "localhost" || lookupSSHConfig(target).hostName != "" {
		return "", nil
	}
	if knownNode(o.pins, name) {
		return name, nil
	}
	key := o.key
	if key == "" {
		key = filepath.Join(filepath.Dir(o.pins), "id")
	}
	if fileExists(key) && !isOpenSSHKey(key) {
		if tc, err := relayTLS(cc.RelayCA); err == nil {
			if nodes, err := queryNodes(ctx, splitList(cc.Relay), tc, []string{key}); err == nil {
				if found, err := matchNode(nodes, name); err != nil || found != "" {
					return found, err
				}
			}
		}
	}
	if isNodeName(ctx, name) {
		return name, nil
	}
	return "", nil
}

// matchNode: nama node (diikat relay) menang atas hostname (dilaporkan agent). Hostname yang
// dipakai lebih dari satu node ditolak agar tidak salah tujuan.
func matchNode(nodes []control.Node, name string) (string, error) {
	var byHost []control.Node
	for _, n := range nodes {
		if n.Name == name {
			return n.Name, nil
		}
		if n.Hostname == name {
			byHost = append(byHost, n)
		}
	}
	id := func(n control.Node) string {
		if n.Name != "" {
			return n.Name
		}
		return n.DeviceID
	}
	switch len(byHost) {
	case 0:
		return "", nil
	case 1:
		return id(byHost[0]), nil
	}
	choices := make([]string, len(byHost))
	for i, n := range byHost {
		choices[i] = id(n)
	}
	return "", usagef("hostname %q is used by several nodes; use the node name: %s", name, strings.Join(choices, ", "))
}
