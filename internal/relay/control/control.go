// Package control adalah bidang kontrol relay: registrasi agent (berbukti kepemilikan kunci),
// pemetaan Device ID → agent, dan routing CONNECT-UDP klien ke agent.
//
// Requirement: FR-303 (relay CONNECT-UDP RFC 9298), FR-309 (akses lewat ID), FR-310 (agent keluar-saja).
package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/relay/data"
	"github.com/adisaputra10/ssh3/internal/telemetry"
	"github.com/adisaputra10/ssh3/internal/wire"
)

// Nilai :protocol relay.
const (
	ProtoAgent = "ssh35-agent" // registrasi agent
	ProtoList  = "ssh35-ls"    // daftar node
)

// HName membawa nama node saat agent mendaftar.
const HName = "Ssh35-Node-Name"

// HToken membawa bukti token relay. Isinya HMAC-SHA256 atas exporter koneksi TLS, bukan token itu
// sendiri: relay palsu tidak mendapat token, dan bukti tidak bisa dipakai ulang di koneksi lain.
const HToken = "Ssh35-Token"

func tokenProof(token string, exporter []byte) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("ssh3-relay-token\x00"))
	m.Write(exporter)
	return base64.RawStdEncoding.EncodeToString(m.Sum(nil))
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// ValidName memeriksa nama node: huruf kecil, angka, titik, strip; tidak berawalan "d35-".
func ValidName(s string) bool { return nameRe.MatchString(s) && !strings.HasPrefix(s, "d35-") }

// Node adalah satu entri daftar.
type Node struct {
	Name     string `json:"name,omitempty"`
	DeviceID string `json:"device_id"`
	// Hostname mesin agent, dilaporkan sendiri oleh agent: bukan nama yang diikat relay.
	Hostname string `json:"hostname,omitempty"`
	// Uptime proses ssh3 agent dalam detik (agent lama: lama tersambung ke relay).
	Uptime int64 `json:"uptime_seconds,omitempty"`
}

// outerPacketSize memberi ruang untuk QUIC bersarang (minimum 1200 B di dalam).
const outerPacketSize = 1350

// InnerPacketSize adalah ukuran paket QUIC bagian dalam saat melewati relay.
const InnerPacketSize = 1200

// Config mengatur relay.
type Config struct {
	TLS *tls.Config
	// Authority adalah host:port pada template; default alamat soket.
	Authority string
	// AllowAgent memutuskan Device ID mana yang boleh mendaftar (nil = semua).
	AllowAgent func(deviceID string) bool
	// Tokens: bila diisi, agent wajib membuktikan salah satu token ini untuk mendaftar (beberapa
	// token = rotasi tanpa putus). Kosong = tanpa token.
	Tokens []string
	// AllowName memutuskan apakah ID boleh memakai nama (nil = siapa cepat selama nama bebas).
	AllowName func(deviceID, name string) bool
	// AllowList memutuskan siapa yang boleh melihat daftar node; nil = ls dimatikan.
	AllowList func(deviceID string) bool
	// TrustedCAs: pemegang sertifikat CA yang valid juga boleh ls (pengguna SSO).
	TrustedCAs  []*identity.PublicKey
	AllowDirect bool // izinkan target UDP biasa (default mati: cegah open relay)
	Metrics     *telemetry.Metrics
	// Log menerima catatan sesi dari agent; nil = dibuang.
	Log func(node, hostname string, r LogRecord)
	// Tap untuk uji.
	Tap func(dir string, p []byte)
}

// HUptime: detik sejak proses agent mulai.
const HUptime = "Ssh35-Uptime"

// HLog: relay meminta agent mengirim catatan sesi (hanya bila relay punya log-dir).
const HLog = "Ssh35-Log"

// HHostname: hostname mesin agent.
const HHostname = "Ssh35-Hostname"

var processStart = time.Now()

// Relay adalah server relay.
type Relay struct {
	cfg   Config
	h3    *http3.Server
	proxy masque.Proxy
	tmpl  *uritemplate.Template

	mu     sync.Mutex
	agents map[string][]*data.Hub // per ID; yang terakhir mendaftar dipakai
	names  map[string]string      // nama → Device ID
	since  map[*data.Hub]time.Time
	hosts  map[*data.Hub]string
}

// New membuat relay.
func New(cfg Config) *Relay {
	return &Relay{cfg: cfg, agents: map[string][]*data.Hub{}, names: map[string]string{}, since: map[*data.Hub]time.Time{}, hosts: map[*data.Hub]string{}}
}

// Template mengembalikan template URI klien (setelah Serve dimulai).
func (r *Relay) Template() string {
	r.mu.Lock()
	t := r.tmpl
	r.mu.Unlock()
	if t == nil {
		return ""
	}
	return t.Raw()
}

// TemplateFor membuat template untuk authority tertentu.
func TemplateFor(authority string) string {
	return "https://" + authority + "/.well-known/masque/udp/{target_host}/{target_port}/"
}

// Serve melayani di pc.
func (r *Relay) Serve(pc net.PacketConn) error {
	auth := r.cfg.Authority
	if auth == "" {
		auth = pc.LocalAddr().String()
	}
	t, err := uritemplate.New(TemplateFor(auth))
	if err != nil {
		return err
	}
	tlsConf := http3.ConfigureTLSConfig(r.cfg.TLS.Clone())
	h3 := &http3.Server{
		TLSConfig:       tlsConf,
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: outerPacketSize, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second},
		EnableDatagrams: true,
		Handler:         http.HandlerFunc(r.serveHTTP),
	}
	r.mu.Lock()
	r.tmpl = t
	r.h3 = h3
	r.mu.Unlock()
	return h3.Serve(pc)
}

// Close menutup relay.
func (r *Relay) Close() error {
	_ = r.proxy.Close()
	r.mu.Lock()
	h3 := r.h3
	r.mu.Unlock()
	if h3 == nil {
		return nil
	}
	return h3.Close()
}

// AgentCount mengembalikan jumlah agent terdaftar.
func (r *Relay) AgentCount() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.agents) }

// HasAgent memeriksa apakah ID terdaftar.
func (r *Relay) HasAgent(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.agents[id] != nil
}

func (r *Relay) serveHTTP(w http.ResponseWriter, req *http.Request) {
	switch req.Proto {
	case ProtoAgent:
		r.register(w, req)
	case ProtoList:
		r.list(w, req)
	default:
		r.client(w, req)
	}
}

func (r *Relay) deny(w http.ResponseWriter, status int, why string) {
	if r.cfg.Metrics != nil {
		r.cfg.Metrics.Policy.WithLabelValues("relay_" + why).Inc()
	}
	http.Error(w, why, status)
}

// proof memverifikasi bukti kepemilikan kunci yang terikat exporter koneksi ini.
func (r *Relay) proof(w http.ResponseWriter, req *http.Request, purpose string) *identity.PublicKey {
	st := req.TLS
	if st == nil || req.Method != http.MethodConnect {
		r.deny(w, 400, "bad_request")
		return nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(req.Header.Get(wire.HID))
	if err != nil {
		r.deny(w, 400, "bad_id")
		return nil
	}
	pub, err := identity.ParsePublic(raw)
	if err != nil {
		r.deny(w, 400, "bad_id")
		return nil
	}
	exp, err := st.ExportKeyingMaterial(wire.ExporterAuth, nil, 32)
	if err != nil {
		r.deny(w, 500, "exporter")
		return nil
	}
	sig, err := base64.RawStdEncoding.DecodeString(req.Header.Get(wire.HPop))
	if err != nil || pub.Verify(identity.RoleClient, exp, []byte(purpose), sig) != nil {
		r.deny(w, 401, "bad_pop") // tanpa bukti memegang kunci, ID tidak bisa diklaim
		return nil
	}
	return pub
}

// Nodes mengembalikan node yang sedang terdaftar, urut nama lalu ID.
func (r *Relay) Nodes() []Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	named := map[string]string{}
	for n, id := range r.names {
		named[id] = n
	}
	out := []Node{}
	for id := range r.agents {
		list := r.agents[id]
		up := int64(time.Since(r.since[list[len(list)-1]]).Seconds())
		out = append(out, Node{Name: named[id], DeviceID: id, Uptime: up, Hostname: r.hosts[list[len(list)-1]]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].DeviceID < out[j].Name+out[j].DeviceID })
	return out
}

func (r *Relay) list(w http.ResponseWriter, req *http.Request) {
	pub := r.proof(w, req, "ssh35-ls")
	if pub == nil {
		return
	}
	if !r.mayList(req, pub) {
		r.deny(w, 403, "list_not_allowed")
		return
	}
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	str := w.(http3.HTTPStreamer).HTTPStream()
	_ = json.NewEncoder(str).Encode(r.Nodes())
	_ = str.Close()
}

func (r *Relay) mayList(req *http.Request, pub *identity.PublicKey) bool {
	if r.cfg.AllowList != nil && r.cfg.AllowList(pub.DeviceID()) {
		return true
	}
	raw, err := base64.RawStdEncoding.DecodeString(req.Header.Get(wire.HCert))
	if err != nil || len(raw) == 0 || len(r.cfg.TrustedCAs) == 0 {
		return false
	}
	c, err := ca.Parse(raw)
	return err == nil && c.Verify(r.cfg.TrustedCAs, time.Now(), pub) == nil
}

// tokenOK memeriksa bukti token; tanpa Tokens selalu benar. Dibandingkan dalam waktu tetap.
func (r *Relay) tokenOK(req *http.Request) bool {
	if len(r.cfg.Tokens) == 0 {
		return true
	}
	exp, err := req.TLS.ExportKeyingMaterial(wire.ExporterAuth, nil, 32)
	if err != nil {
		return false
	}
	got := []byte(req.Header.Get(HToken))
	ok := false
	for _, t := range r.cfg.Tokens {
		if subtle.ConstantTimeCompare(got, []byte(tokenProof(t, exp))) == 1 {
			ok = true
		}
	}
	return ok
}

func (r *Relay) register(w http.ResponseWriter, req *http.Request) {
	pub := r.proof(w, req, "ssh35-agent-register")
	if pub == nil {
		return
	}
	if !r.tokenOK(req) {
		r.deny(w, 401, "bad_token") // token salah, kosong, atau agent tanpa token
		return
	}
	id := pub.DeviceID()
	if r.cfg.AllowAgent != nil && !r.cfg.AllowAgent(id) {
		r.deny(w, 403, "agent_not_allowed")
		return
	}
	name := req.Header.Get(HName)
	if name != "" {
		if !ValidName(name) || (r.cfg.AllowName != nil && !r.cfg.AllowName(id, name)) {
			r.deny(w, 403, "name_not_allowed")
			return
		}
	}
	if r.cfg.Log != nil {
		w.Header().Set(HLog, "1")
	}
	since := time.Now()
	if up, err := strconv.ParseInt(req.Header.Get(HUptime), 10, 64); err == nil && up > 0 && up < 1<<31 {
		since = since.Add(-time.Duration(up) * time.Second)
	}
	// Reserve name and check ownership atomically under r.mu to prevent TOCTOU races.
	r.mu.Lock()
	if name != "" {
		if owner, taken := r.names[name]; taken && owner != id && r.agents[owner] != nil {
			r.mu.Unlock()
			r.deny(w, 409, "name_taken")
			return
		}
		r.names[name] = id
	}
	r.mu.Unlock()
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	str := w.(http3.HTTPStreamer).HTTPStream()
	hub := data.NewHub(str)
	hub.Tap = r.cfg.Tap
	r.mu.Lock()
	r.since[hub] = since
	if h := strings.ToLower(req.Header.Get(HHostname)); ValidName(h) {
		r.hosts[hub] = h
	}
	r.agents[id] = append(r.agents[id], hub)
	if name != "" {
		r.names[name] = id
	}
	r.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	hostname := strings.ToLower(req.Header.Get(HHostname))
	if !ValidName(hostname) {
		hostname = ""
	}
	node := name
	if node == "" {
		node = id
	}
	go func() { // stream pendaftaran membawa catatan sesi; putus = agent hilang
		defer cancel()
		var emit func(LogRecord)
		if r.cfg.Log != nil {
			emit = func(rec LogRecord) { r.cfg.Log(node, hostname, rec) }
		}
		readLogs(str, emit)
	}()
	_ = hub.Run(ctx)
	// Proses lain berkunci sama mungkin masih tersambung: buang hanya sambungan ini.
	r.mu.Lock()
	delete(r.since, hub)
	delete(r.hosts, hub)
	r.agents[id] = slices.DeleteFunc(r.agents[id], func(h *data.Hub) bool { return h == hub })
	if len(r.agents[id]) == 0 {
		delete(r.agents, id)
		if r.names[name] == id {
			delete(r.names, name)
		}
	}
	r.mu.Unlock()
	_ = str.Close()
}

func (r *Relay) client(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	tmpl := r.tmpl
	r.mu.Unlock()
	preq, err := masque.ParseProxyRequest(req, tmpl)
	if err != nil {
		var pe *masque.ProxyRequestParseError
		if errors.As(err, &pe) {
			w.WriteHeader(pe.HTTPStatus)
		} else {
			w.WriteHeader(400)
		}
		return
	}
	r.mu.Lock()
	targetHost, _, _ := net.SplitHostPort(preq.Target)
	if id, ok := r.names[targetHost]; ok {
		targetHost = id
	}
	var hub *data.Hub
	if list := r.agents[targetHost]; len(list) > 0 {
		hub = list[len(list)-1]
	}
	r.mu.Unlock()
	if hub == nil {
		if !r.cfg.AllowDirect {
			r.deny(w, 404, "unknown_target")
			return
		}
		_ = r.proxy.Proxy(flushWriter{w}, preq)
		return
	}
	a, closeFlow, err := hub.NewFlow()
	if err != nil {
		r.deny(w, 500, "flow")
		return
	}
	defer closeFlow()
	if r.cfg.Metrics != nil {
		r.cfg.Metrics.Connections.WithLabelValues("ssh35", "relay", "ok").Inc()
	}
	_ = r.proxy.ProxyConnectedSocket(flushWriter{w}, preq, a)
}

// ---------------------------------------------------------------------------------------

// Agent mendaftarkan diri ke relay (koneksi keluar saja) dan menyediakan PacketConn virtual.
type Agent struct {
	logOnce sync.Once
	queue   chan LogRecord
	dropped atomic.Uint64
	logOff  atomic.Bool  // relay tidak meminta catatan
	senders atomic.Int32 // pengirim catatan yang sedang tersambung

	Key *identity.Key
	// TLS klien ke relay.
	TLS *tls.Config
	// Name adalah nama node opsional.
	Name string
	// Token dibuktikan ke relay yang mewajibkan token; kosong = tanpa token.
	Token string
}

// hello membuka koneksi ke relay dan mengirim CONNECT berbukti kunci.
func hello(ctx context.Context, relayAddr string, tlsCfg *tls.Config, key *identity.Key, proto, purpose, name, token string, cert []byte) (*quic.Conn, *http3.RequestStream, http.Header, error) {
	tlsConf := tlsCfg.Clone()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	qc, err := quic.DialAddr(ctx, relayAddr, tlsConf, &quic.Config{EnableDatagrams: true, InitialPacketSize: outerPacketSize, KeepAlivePeriod: 5 * time.Second, MaxIdleTimeout: 15 * time.Second})
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error) (*quic.Conn, *http3.RequestStream, http.Header, error) {
		_ = qc.CloseWithError(0, "")
		return nil, nil, nil, err
	}
	hc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	select {
	case <-hc.ReceivedSettings():
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	st := qc.ConnectionState().TLS
	exp, err := st.ExportKeyingMaterial(wire.ExporterAuth, nil, 32)
	if err != nil {
		return fail(err)
	}
	sig, err := key.Sign(identity.RoleClient, exp, []byte(purpose))
	if err != nil {
		return fail(err)
	}
	// ReadResponse tidak mengenal ctx: tanpa ini relay yang tidak pernah membalas (tetapi koneksinya
	// tetap hidup) membuat agent menunggu selamanya alih-alih mencoba lagi.
	stop := context.AfterFunc(ctx, func() { _ = qc.CloseWithError(0, "timeout") })
	defer stop()
	rs, err := hc.OpenRequestStream(ctx)
	if err != nil {
		return fail(err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+relayAddr+"/"+proto, nil)
	req.Proto = proto
	req.Header.Set(wire.HID, base64.RawStdEncoding.EncodeToString(key.Public().Marshal()))
	req.Header.Set(wire.HPop, base64.RawStdEncoding.EncodeToString(sig))
	if name != "" {
		req.Header.Set(HName, name)
	}
	if proto == ProtoAgent {
		req.Header.Set(HUptime, strconv.FormatInt(int64(time.Since(processStart).Seconds()), 10))
		if h, err := os.Hostname(); err == nil {
			req.Header.Set(HHostname, h)
		}
	}
	if token != "" {
		req.Header.Set(HToken, tokenProof(token, exp))
	}
	if len(cert) > 0 {
		req.Header.Set(wire.HCert, base64.RawStdEncoding.EncodeToString(cert))
	}
	if err := rs.SendRequestHeader(req); err != nil {
		return fail(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 && proto == ProtoAgent {
			return fail(fmt.Errorf("relay refused: wrong or missing token (relay-token)"))
		}
		return fail(fmt.Errorf("relay refused: %s", resp.Status))
	}
	return qc, rs, resp.Header, nil
}

func (a *Agent) connect(ctx context.Context, relayAddr string) (*data.VConn, *quic.Conn, io.Writer, error) {
	qc, rs, hdr, err := hello(ctx, relayAddr, a.TLS, a.Key, ProtoAgent, "ssh35-agent-register", a.Name, a.Token, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	a.logOff.Store(hdr.Get(HLog) != "1") // relay yang menentukan: tanpa permintaan relay, tidak ada catatan
	vc := data.NewVConn(rs, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22})
	go vc.Run(context.Background())
	return vc, qc, rs, nil
}

// Connect mendaftar sekali dan mengembalikan PacketConn virtual untuk server SSH3.5.
func (a *Agent) Connect(ctx context.Context, relayAddr string) (*data.VConn, func(), error) {
	vc, qc, _, err := a.connect(ctx, relayAddr)
	if err != nil {
		return nil, nil, err
	}
	return vc, func() { _ = vc.Close(); _ = qc.CloseWithError(0, "agent bye") }, nil
}

// Run menjaga registrasi ke satu relay sampai ctx selesai: menyambung ulang dengan backoff
// bila relay mati atau direstart. serve dipanggil untuk tiap koneksi baru; sesi yang hidup di
// server yang sama bisa dilanjutkan klien lewat koneksi berikutnya (FR-306).
func (a *Agent) Run(ctx context.Context, relayAddr string, serve func(net.PacketConn) error, logf func(string, ...any)) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	backoff := 500 * time.Millisecond
	for ctx.Err() == nil {
		cx, cancel := context.WithTimeout(ctx, 10*time.Second)
		vc, qc, rs, err := a.connect(cx, relayAddr)
		cancel()
		if err != nil {
			logf("relay %s cannot be reached yet: %v", relayAddr, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 5*time.Second)
			continue
		}
		backoff = 500 * time.Millisecond
		logf("registered with %s", relayAddr)
		go func() { _ = serve(vc) }()
		go a.sendLogs(qc.Context(), rs)
		select {
		case <-ctx.Done():
			_ = qc.CloseWithError(0, "agent bye")
			_ = vc.Close()
			return
		case <-qc.Context().Done():
			logf("connection to %s lost; reconnecting", relayAddr)
			_ = vc.Close()
		}
	}
}

// List mengambil daftar node dari relay.
func List(ctx context.Context, relayAddr string, relayTLS *tls.Config, key *identity.Key, cert []byte) ([]Node, error) {
	qc, rs, _, err := hello(ctx, relayAddr, relayTLS, key, ProtoList, "ssh35-ls", "", "", cert)
	if err != nil {
		return nil, err
	}
	defer qc.CloseWithError(0, "")
	var out []Node
	err = json.NewDecoder(io.LimitReader(rs, 1<<20)).Decode(&out)
	return out, err
}

// DialViaRelay membuka flow CONNECT-UDP ke agent dengan Device ID tertentu.
// Mengembalikan PacketConn untuk klien SSH3.5 (QUIC ujung-ke-ujung di atasnya).
func DialViaRelay(ctx context.Context, relayAddr string, relayTLS *tls.Config, target string) (net.PacketConn, net.Addr, error) {
	if !ValidName(target) {
		if err := identity.ParseDeviceID(target); err != nil {
			return nil, nil, err
		}
	}
	deviceID := target
	tmpl, err := uritemplate.New(TemplateFor(relayAddr))
	if err != nil {
		return nil, nil, err
	}
	tc := relayTLS.Clone()
	tc.NextProtos = []string{http3.NextProtoH3}
	tr := &masque.Transport{TLSClientConfig: tc, QUICConfig: &quic.Config{EnableDatagrams: true, InitialPacketSize: outerPacketSize, KeepAlivePeriod: 5 * time.Second, MaxIdleTimeout: 15 * time.Second}}
	rq, err := masque.NewRequest(ctx, tmpl, net.JoinHostPort(deviceID, "22"))
	if err != nil {
		return nil, nil, err
	}
	conn, resp, err := tr.Dial(rq)
	if err != nil {
		if resp != nil && resp.StatusCode == 404 {
			return nil, nil, fmt.Errorf("relay: agent %s is not registered", deviceID)
		}
		return nil, nil, err
	}
	return conn, conn.RemoteAddr(), nil
}

// IsDeviceID memeriksa awalan ID.
func IsDeviceID(s string) bool { return strings.HasPrefix(s, "d35-") }

// flushWriter menambal ketidakcocokan masque-go v0.6.0 dengan quic-go v0.67: header respons
// untuk stream yang diambil lewat HTTPStream() baru terkirim saat di-flush, sedangkan masque-go
// hanya memanggil WriteHeader. (Dicatat di docs/COVERAGE.md sebagai temuan M0.)
type flushWriter struct{ http.ResponseWriter }

func (f flushWriter) WriteHeader(code int) {
	f.ResponseWriter.WriteHeader(code)
	if fl, ok := f.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (f flushWriter) HTTPStream() *http3.Stream {
	return f.ResponseWriter.(http3.HTTPStreamer).HTTPStream()
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }
