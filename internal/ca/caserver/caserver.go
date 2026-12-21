// Package caserver adalah layanan HTTPS CA: menukar ID token OIDC + kunci publik klien dengan
// sertifikat SSH3.5 berumur pendek. Token hanya dikirim ke sini, tidak pernah ke node.
//
// Requirement: FR-402, FR-403, FR-404, FR-405.
package caserver

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/sso"
)

// Path endpoint penerbitan.
const Path = "/v1/certificate"

// Request dari `ssh35 login`.
type Request struct {
	Token     string `json:"token"`
	PublicKey string `json:"public_key"` // wire, base64
	TTL       int    `json:"ttl_seconds,omitempty"`
}

// Response berisi sertifikat atau pesan penolakan.
type Response struct {
	Certificate string `json:"certificate,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Rules adalah kebijakan akses; minimal satu daftar harus terisi (tidak ada "izinkan semua").
type Rules struct {
	Emails  []string
	Domains []string
	Groups  []string
	// Kinds membatasi jenis channel dalam sertifikat; kosong = semua.
	Kinds []core.ChannelKind
}

// Policy membuat ca.Policy dari aturan (FR-404).
func (r Rules) Policy() (ca.Policy, error) {
	if len(r.Emails)+len(r.Domains)+len(r.Groups) == 0 {
		return nil, errors.New("caserver: kebijakan kosong; tentukan email, domain, atau grup yang diizinkan")
	}
	return func(c *sso.Claims) ([]string, core.Capability, error) {
		allowed := slices.ContainsFunc(c.Groups, func(g string) bool { return slices.Contains(r.Groups, g) })
		if c.Email != "" && c.EmailVerified { // email belum diverifikasi IdP tidak dipercaya
			email := strings.ToLower(c.Email)
			_, domain, _ := strings.Cut(email, "@")
			eq := func(v string) func(string) bool {
				return func(a string) bool { return strings.EqualFold(a, v) }
			}
			allowed = allowed || slices.ContainsFunc(r.Emails, eq(email)) || slices.ContainsFunc(r.Domains, eq(domain))
		}
		if !allowed {
			return nil, core.Capability{}, errors.New("akun ini tidak diizinkan")
		}
		name := c.Subject
		if c.Email != "" && c.EmailVerified {
			name = c.Email
		}
		return []string{name}, core.Capability{Kinds: r.Kinds}, nil
	}, nil
}

// Handler melayani penerbitan. audit (boleh nil) menerima setiap keputusan.
func Handler(c *ca.CA, audit func(user, keyID string, err error)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+Path, func(w http.ResponseWriter, r *http.Request) {
		reply := func(status int, resp Response) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(resp)
		}
		var req Request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			reply(400, Response{Error: "permintaan tidak valid"})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil {
			reply(400, Response{Error: "kunci publik tidak valid"})
			return
		}
		pub, err := identity.ParsePublic(raw)
		if err != nil {
			reply(400, Response{Error: "kunci publik tidak valid"})
			return
		}
		cert, err := c.Issue(r.Context(), req.Token, pub, time.Duration(req.TTL)*time.Second)
		if audit != nil {
			user := ""
			if cert != nil {
				user = cert.Subject
			}
			audit(user, pub.DeviceID(), err)
		}
		if err != nil {
			reply(403, Response{Error: err.Error()})
			return
		}
		reply(200, Response{Certificate: base64.StdEncoding.EncodeToString(cert.Marshal())})
	})
	return mux
}
