package cli

// Login gaya SSH2: private key OpenSSH (termasuk ber-passphrase), password, known_hosts.

import (
	"bufio"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"

	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/service"
)

// readSecret meminta rahasia tanpa menampilkannya. Urutan seperti ssh: program SSH35_ASKPASS
// bila diset, selain itu terminal. Rahasia tidak pernah diterima sebagai argumen.
func readSecretFrom(stdin io.Reader, prompt string) (string, error) {
	if p := os.Getenv("SSH35_ASKPASS"); p != "" {
		out, err := exec.Command(p, prompt).Output()
		if err != nil {
			return "", fmt.Errorf("askpass: %w", err)
		}
		return strings.TrimRight(string(out), "\r\n"), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) || stdin != io.Reader(os.Stdin) {
		return "", errors.New("a terminal is needed to type the password (or set SSH35_ASKPASS)")
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

func readSecret(prompt string) (string, error) { return readSecretFrom(Stdin, prompt) }

// isOpenSSHKey membedakan private key OpenSSH/PEM biasa dari kunci SSH35.
func isOpenSSHKey(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	head, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return strings.HasPrefix(head, "-----BEGIN") && strings.Contains(head, "PRIVATE KEY") && !strings.Contains(head, "SSH35")
}

func loadSSHSigner(stdin io.Reader, path string, profile agility.Profile) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(b)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		pw, perr := readSecretFrom(stdin, "Passphrase for "+path+": ")
		if perr != nil {
			return nil, perr
		}
		s, err = ssh.ParsePrivateKeyWithPassphrase(b, []byte(pw))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if ck, ok := s.PublicKey().(ssh.CryptoPublicKey); ok { // FR-204
		if pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
			w, err := agility.CheckRSA(profile, pk.N.BitLen())
			if err != nil {
				return nil, fmt.Errorf("%s: %w (use --profile compat if an old server requires it)", path, err)
			}
			if w != "" {
				fmt.Fprintln(os.Stderr, "ssh3: WARNING:", w)
			}
		}
	}
	return s, nil
}

// sshAuthMethods: kunci (yang diminta, atau bawaan ~/.ssh), lalu password.
func sshAuthMethods(o connectOpts, profile agility.Profile, user, target string) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if !o.password {
		if o.ssh2Key != "" {
			s, err := loadSSHSigner(o.stdin, o.ssh2Key, profile)
			if err != nil {
				return nil, err
			}
			methods = append(methods, ssh.PublicKeys(s))
		} else if home, err := os.UserHomeDir(); err == nil {
			methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
				var out []ssh.Signer
				for _, n := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
					p := filepath.Join(home, ".ssh", n)
					if _, err := os.Stat(p); err != nil {
						continue
					}
					s, err := loadSSHSigner(o.stdin, p, profile)
					if err != nil {
						fmt.Fprintln(os.Stderr, "ssh3: key skipped:", err)
						continue
					}
					out = append(out, s)
				}
				return out, nil
			}))
		}
	}
	ask := func() (string, error) { return readSecretFrom(o.stdin, fmt.Sprintf("Password %s@%s: ", user, target)) }
	methods = append(methods, ssh.PasswordCallback(ask),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				if i < len(echos) && echos[i] {
					return nil, errors.New("non-secret keyboard-interactive prompts are not supported yet")
				}
				v, err := ask()
				if err != nil {
					return nil, err
				}
				ans[i] = v
			}
			return ans, nil
		}))
	return methods, nil
}

// hostKeys memverifikasi known_hosts; acceptNew menambahkan host yang BELUM dikenal.
// Kunci yang berubah selalu ditolak. algs = jenis kunci yang sudah tercatat untuk host itu.
func hostKeys(stdin io.Reader, path, addr string, acceptNew bool) (cb ssh.HostKeyCallback, algs []string, err error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, err
		}
		path = filepath.Join(home, ".ssh", "known_hosts")
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return nil, nil, err
		}
	}
	check, err := knownhosts.New(path)
	if err != nil {
		return nil, nil, err
	}
	// Tanyakan jenis kunci yang tercatat dengan kunci tiruan.
	var ke *knownhosts.KeyError
	probe := &net.TCPAddr{IP: net.IPv4zero}
	if errors.As(check(addr, probe, dummyKey{}), &ke) {
		for _, k := range ke.Want {
			t := k.Key.Type()
			if t == ssh.KeyAlgoRSA {
				algs = append(algs, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
			} else if !slices.Contains(algs, t) {
				algs = append(algs, t)
			}
		}
	}
	cb = func(host string, remote net.Addr, key ssh.PublicKey) error {
		err := check(host, remote, key)
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) {
			return err
		}
		fp := ssh.FingerprintSHA256(key)
		if len(ke.Want) > 0 {
			return fmt.Errorf("HOST KEY FOR %s CHANGED (%s); possible attack. Check %s", host, fp, path)
		}
		if !acceptNew && !confirmHost(stdin, host, key.Type(), fp) {
			return fmt.Errorf("host %s is not known yet (%s %s); verify it, then use --accept-new", host, key.Type(), fp)
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = fmt.Fprintf(f, "\n%s\n", knownhosts.Line([]string{knownhosts.Normalize(host)}, key))
		return err
	}
	return cb, algs, nil
}

// confirmHost bertanya seperti ssh saat host baru; tanpa terminal jawabannya selalu tidak.
func confirmHost(stdin io.Reader, host, keyType, fingerprint string) bool {
	fd := int(os.Stdin.Fd())
	if stdin != io.Reader(os.Stdin) || !term.IsTerminal(fd) {
		return false
	}
	fmt.Fprintf(os.Stderr, "Host %s is not known yet.\nKey fingerprint %s: %s\nContinue connecting (yes/no)? ", host, keyType, fingerprint)
	buf := make([]byte, 64)
	n, _ := os.Stdin.Read(buf) // satu baris; jangan membaca lebih dari itu
	return strings.EqualFold(strings.TrimSpace(string(buf[:n])), "yes")
}

type dummyKey struct{}

func (dummyKey) Type() string                        { return "dummy" }
func (dummyKey) Marshal() []byte                     { return []byte("dummy") }
func (dummyKey) Verify([]byte, *ssh.Signature) error { return errors.New("dummy") }

func dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "tcp", addr)
}

// ---- password di sisi server (mati secara bawaan) ----

func readPasswordFile(path string) (map[string][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string][]byte{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		user, hash, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("%s: lines must be user:bcrypt-hash", path)
		}
		if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return nil, fmt.Errorf("%s: hash for %s is not bcrypt", path, user)
		}
		m[user] = []byte(hash)
	}
	return m, sc.Err()
}

// passwordAuth memverifikasi password; pengguna tak dikenal memakan waktu yang sama.
func passwordAuth(users map[string][]byte) func(string, []byte) (service.Principal, error) {
	dummy, _ := bcrypt.GenerateFromPassword([]byte("not-used"), bcrypt.DefaultCost)
	return func(user string, pw []byte) (service.Principal, error) {
		hash, ok := users[user]
		if !ok {
			hash = dummy
		}
		if err := bcrypt.CompareHashAndPassword(hash, pw); err != nil || !ok {
			time.Sleep(time.Second) // perlambat tebakan
			return service.Principal{}, errors.New("wrong password")
		}
		return service.Principal{Name: user, Source: "password"}, nil
	}
}

func runPasswd(args []string, stdout io.Writer) error {
	if len(args) != 2 || strings.ContainsAny(args[1], ": \t\n") {
		return usagef("passwd FILE USER")
	}
	path, user := args[0], args[1]
	pw, err := readSecret("New password for " + user + ": ")
	if err != nil {
		return err
	}
	if len(pw) < 10 {
		return errors.New("the password must be at least 10 characters")
	}
	if os.Getenv("SSH35_ASKPASS") == "" {
		again, err := readSecret("Ulangi: ")
		if err != nil {
			return err
		}
		if again != pw {
			return errors.New("passwords do not match")
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	users := map[string][]byte{}
	if _, err := os.Stat(path); err == nil {
		if users, err = readPasswordFile(path); err != nil {
			return err
		}
	}
	users[user] = hash
	var b strings.Builder
	names := make([]string, 0, len(users))
	for u := range users {
		names = append(names, u)
	}
	slices.Sort(names)
	for _, u := range names {
		fmt.Fprintf(&b, "%s:%s\n", u, users[u])
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "password for %s saved in %s\n", user, path)
	return nil
}
