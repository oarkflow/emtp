// Command demo runs a single-user local HTTPS example. Its witness shares the
// same host and rollback domain, and its account policy is intentionally fixed
// to one pre-provisioned demo device. It is not a production deployment.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	emtp "emtp"
	"emtp/checkpoint"
	hardenedapp "emtp/examples/hardenedapp"
	"emtp/witness"
)

const (
	demoCredential = "demo-device"
	demoPrincipal  = "demo-user"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:8443", "HTTPS listen address")
	origin := flag.String("origin", "https://localhost:8443", "exact browser origin")
	cert := flag.String("cert", "", "TLS certificate PEM")
	certKey := flag.String("key", "", "TLS private key PEM")
	stateDir := flag.String("state", "./.hardened-demo", "local demo state directory")
	flag.Parse()
	if err := os.MkdirAll(*stateDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(*stateDir, 0700); err != nil {
		return err
	}
	if (*cert == "") != (*certKey == "") {
		return errors.New("provide both -cert and -key, or omit both to generate a local certificate")
	}
	if *cert == "" {
		var err error
		*cert, *certKey, err = localCertificate(*stateDir)
		if err != nil {
			return err
		}
		log.Printf("using self-signed localhost certificate %s (approve it only for this local demo)", *cert)
	}

	store, err := openDemo(*stateDir)
	if err != nil {
		return err
	}
	defer store.close()

	base := func(ctx context.Context, route string, body []byte) (int, []byte) {
		if route == "echo" {
			return 200, body
		}
		return 404, nil
	}
	uploadHandler, err := emtp.NewUploadGateway(store.begin, store.open, store.authorizeUpload, base)
	if err != nil {
		return err
	}
	handler, err := emtp.NewDownloadGateway(store.openDownload, uploadHandler)
	if err != nil {
		return err
	}
	app := hardenedapp.ApplicationFunc(handler)
	policy := localPolicy{}
	server, err := hardenedapp.NewServer(*origin, store.credentials, nil, policy, logAudit{}, app, nil)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/emtp/", server)
	static := emtp.BrowserDemo()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/hardened-example", http.StatusTemporaryRedirect)
			return
		}
		static.ServeHTTP(w, r)
	}))
	httpServer := &http.Server{
		Addr: *addr, Handler: mux,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}
	log.Printf("local hardened demo at %s (credential ID %s)", *origin, demoCredential)
	log.Printf("paste the local demo secret from %s into the browser page", filepath.Join(*stateDir, "demo.secret"))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()
	if err := httpServer.ListenAndServeTLS(*cert, *certKey); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type localPolicy struct{}

func (localPolicy) Authorize(_ context.Context, info emtp.SessionInfo, route string, _ []byte) (bool, error) {
	if info.Principal != demoPrincipal || info.CredentialID != demoCredential || info.Suite != emtp.PQPeerSuite {
		return false, nil
	}
	switch route {
	case "echo", emtp.DownloadMetaRoute, emtp.DownloadChunkRoute,
		emtp.UploadBeginRoute, emtp.UploadStatusRoute, emtp.UploadChunkRoute,
		emtp.UploadCommitRoute, emtp.UploadAbortRoute:
		return true, nil
	default:
		return false, nil
	}
}
func (localPolicy) AuthorizeOperation(context.Context, emtp.SessionInfo, string, []byte) (bool, error) {
	return false, nil
}

type logAudit struct{}

func (logAudit) Record(_ context.Context, event hardenedapp.AuditEvent) error {
	log.Printf("audit decision=%s principal=%s credential=%s generation=%d route=%s", event.Decision, event.Principal, event.CredentialID, event.CredentialGeneration, event.Route)
	return nil
}

type demoStore struct {
	root        string
	mu          sync.Mutex
	witness     *witness.Store
	credentials *emtp.CredentialStore
}

func openDemo(root string) (*demoStore, error) {
	wkey, err := keyFile(filepath.Join(root, "witness.key"))
	if err != nil {
		return nil, err
	}
	w, err := witness.Open(filepath.Join(root, "witness.journal"), wkey, !exists(filepath.Join(root, "witness.journal")))
	clear(wkey)
	if err != nil {
		return nil, err
	}
	d := &demoStore{root: root, witness: w}
	anchor := &checkpoint.Config{Authority: w, Stream: "demo-credentials"}
	cpath := filepath.Join(root, "credentials.journal")
	first := !exists(cpath)
	ckey, err := keyFile(filepath.Join(root, "credentials.key"))
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	d.credentials, err = emtp.OpenCredentialStoreAnchored(cpath, ckey, first, anchor)
	clear(ckey)
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	if first {
		secret, e := randomSecret()
		if e != nil {
			d.close()
			return nil, e
		}
		encoded := emtp.Encode(secret)
		if e = d.credentials.Put(demoCredential, demoPrincipal, secret); e == nil {
			e = writeExclusive(filepath.Join(root, "demo.secret"), []byte(encoded+"\n"), 0600)
		}
		clear(secret)
		if e != nil {
			d.close()
			return nil, e
		}
		log.Printf("created local demo device; its secret is in %s", filepath.Join(root, "demo.secret"))
	} else if _, ok := d.credentials.CredentialVersion(demoCredential); !ok {
		d.close()
		return nil, errors.New("demo credential missing; reinitialize local demo state")
	} else {
		secretPath := filepath.Join(root, "demo.secret")
		st, e := os.Stat(secretPath)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			d.close()
			return nil, errors.New("demo.secret missing or has unsafe permissions")
		}
		encoded, e := os.ReadFile(secretPath)
		if e == nil {
			var secret []byte
			secret, e = emtp.Decode(strings.TrimSpace(string(encoded)), 32)
			clear(secret)
		}
		clear(encoded)
		if e != nil {
			d.close()
			return nil, errors.New("demo.secret is invalid")
		}
	}
	for _, dir := range []string{"staging", "objects", "metadata"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			d.close()
			return nil, err
		}
	}
	return d, nil
}

func (d *demoStore) close() {
	if d.credentials != nil {
		_ = d.credentials.Close()
	}
	if d.witness != nil {
		_ = d.witness.Close()
	}
}

func (d *demoStore) begin(ctx context.Context, info emtp.SessionInfo, resource string, size uint64) (emtp.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return emtp.UploadInfo{}, err
	}
	if resource != "demo-files" || size > emtp.MaxUploadSize {
		return emtp.UploadInfo{}, errors.New("upload policy denied")
	}
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return emtp.UploadInfo{}, err
	}
	id := base64.RawURLEncoding.EncodeToString(b[:])
	meta := uploadMeta{ID: id, Resource: resource, Principal: info.Principal, Credential: info.CredentialID, Generation: info.CredentialGeneration, Size: size}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := writeJSONExclusive(d.metaPath(id), meta); err != nil {
		return emtp.UploadInfo{}, err
	}
	f, err := os.OpenFile(d.stagePath(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		_ = os.Remove(d.metaPath(id))
		return emtp.UploadInfo{}, err
	}
	if err = f.Sync(); err == nil {
		err = f.Close()
	} else {
		_ = f.Close()
	}
	if err != nil {
		return emtp.UploadInfo{}, err
	}
	return meta.info(), nil
}

func (d *demoStore) open(ctx context.Context, info emtp.SessionInfo, id string) (emtp.UploadTransaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	m, err := d.readMeta(id)
	if err != nil {
		return nil, err
	}
	if !m.ownedBy(info) {
		return nil, errors.New("upload unavailable")
	}
	path := d.stagePath(id)
	if _, err = os.Stat(d.objectPath(id)); err == nil {
		if !m.Committed {
			m.Committed = true
			if err = writeJSONAtomic(d.metaPath(id), m); err != nil {
				return nil, err
			}
		}
		return &uploadTx{store: d, meta: m}, nil
	}
	if m.Committed {
		return nil, errors.New("committed upload object missing")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() < 0 || uint64(st.Size()) > m.Size {
		return nil, errors.New("invalid staged size")
	}
	// The file is fsynced before Append returns. If a crash happened after the
	// data sync but before metadata update, the actual file length is authoritative.
	m.Offset = uint64(st.Size())
	if err = writeJSONAtomic(d.metaPath(id), m); err != nil {
		return nil, err
	}
	return &uploadTx{store: d, meta: m}, nil
}

func (d *demoStore) authorizeUpload(ctx context.Context, info emtp.SessionInfo, resource, action string) bool {
	if ctx.Err() != nil || info.Principal != demoPrincipal || info.CredentialID != demoCredential {
		return false
	}
	if resource != "demo-files" {
		return false
	}
	switch action {
	case "begin", "status", "chunk", "commit", "abort":
		// OpenUpload separately enforces ownership of the specific upload ID.
		return true
	default:
		return false
	}
}

func (d *demoStore) openDownload(ctx context.Context, info emtp.SessionInfo, id string) (emtp.DownloadSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return emtp.DownloadSnapshot{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	m, err := d.readMeta(id)
	if err != nil || !m.Committed || !m.ownedBy(info) {
		return emtp.DownloadSnapshot{}, errors.New("download unavailable")
	}
	f, err := os.Open(d.objectPath(id))
	if err != nil {
		return emtp.DownloadSnapshot{}, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return emtp.DownloadSnapshot{}, err
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%s:%d:%d", id, st.Size(), st.ModTime().UnixNano()))
	return emtp.DownloadSnapshot{Revision: "v1-" + base64.RawURLEncoding.EncodeToString(sum[:12]), Size: uint64(st.Size()), Reader: f}, nil
}

type uploadMeta struct {
	ID         string `json:"id"`
	Resource   string `json:"resource"`
	Principal  string `json:"principal"`
	Credential string `json:"credential"`
	Generation uint64 `json:"generation"`
	Size       uint64 `json:"size"`
	Offset     uint64 `json:"offset"`
	Committed  bool   `json:"committed"`
}

func (m uploadMeta) info() emtp.UploadInfo {
	return emtp.UploadInfo{ID: m.ID, Resource: m.Resource, Size: m.Size, Offset: m.Offset, ChunkSize: emtp.UploadChunkLimit}
}
func (m uploadMeta) ownedBy(i emtp.SessionInfo) bool {
	return m.Principal == i.Principal && m.Credential == i.CredentialID && m.Generation == i.CredentialGeneration
}

type uploadTx struct {
	store *demoStore
	meta  uploadMeta
}

func (t *uploadTx) Info() emtp.UploadInfo { return t.meta.info() }
func (t *uploadTx) Close() error          { return nil }
func (t *uploadTx) Append(ctx context.Context, offset uint64, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	m, err := t.store.readMeta(t.meta.ID)
	if err != nil {
		return err
	}
	if m.Committed || offset != m.Offset || uint64(len(data)) > m.Size-m.Offset {
		return errors.New("invalid upload offset")
	}
	f, err := os.OpenFile(t.store.stagePath(m.ID), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err == nil && uint64(st.Size()) != m.Offset {
		err = errors.New("staged offset mismatch")
	}
	if err == nil {
		var n int
		n, err = f.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	m.Offset += uint64(len(data))
	if err = writeJSONAtomic(t.store.metaPath(m.ID), m); err != nil {
		return err
	}
	t.meta = m
	return nil
}
func (t *uploadTx) Commit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	m, err := t.store.readMeta(t.meta.ID)
	if err != nil {
		return err
	}
	if m.Committed {
		return nil
	}
	if m.Offset != m.Size {
		return errors.New("incomplete upload")
	}
	f, err := os.OpenFile(t.store.stagePath(m.ID), os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(t.store.stagePath(m.ID), t.store.objectPath(m.ID)); err != nil {
		return err
	}
	m.Committed = true
	if err = writeJSONAtomic(t.store.metaPath(m.ID), m); err != nil {
		return err
	}
	t.meta = m
	return nil
}
func (t *uploadTx) Abort(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	m, err := t.store.readMeta(t.meta.ID)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if m.Committed {
		return errors.New("already committed")
	}
	_ = os.Remove(t.store.stagePath(m.ID))
	_ = os.Remove(t.store.metaPath(m.ID))
	return nil
}

func (d *demoStore) metaPath(id string) string   { return filepath.Join(d.root, "metadata", id+".json") }
func (d *demoStore) stagePath(id string) string  { return filepath.Join(d.root, "staging", id+".part") }
func (d *demoStore) objectPath(id string) string { return filepath.Join(d.root, "objects", id) }
func (d *demoStore) readMeta(id string) (uploadMeta, error) {
	if !validOpaque(id) {
		return uploadMeta{}, os.ErrNotExist
	}
	b, err := os.ReadFile(d.metaPath(id))
	if err != nil {
		return uploadMeta{}, err
	}
	var m uploadMeta
	err = json.Unmarshal(b, &m)
	if err == nil && (m.ID != id || !validOpaque(m.ID) || m.Resource != "demo-files" || m.Offset > m.Size) {
		err = errors.New("invalid upload metadata")
	}
	return m, err
}

func validOpaque(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}
func writeJSONExclusive(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writeExclusive(path, b, 0600)
}
func writeJSONAtomic(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	var r [8]byte
	if _, e = rand.Read(r[:]); e != nil {
		return e
	}
	tmp := path + "." + base64.RawURLEncoding.EncodeToString(r[:]) + ".tmp"
	if e = writeExclusive(tmp, b, 0600); e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		_ = os.Remove(tmp)
	}
	return e
}
func writeExclusive(path string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(path)
	}
	return e
}
func keyFile(path string) ([]byte, error) {
	if b, e := os.ReadFile(path); e == nil {
		if len(b) != 32 {
			return nil, errors.New("invalid demo key length")
		}
		return b, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return nil, e
	}
	if e := writeExclusive(path, b, 0600); e != nil {
		clear(b)
		return nil, e
	}
	return b, nil
}
func randomSecret() ([]byte, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	if e != nil {
		clear(b)
	}
	return b, e
}
func exists(path string) bool { _, e := os.Stat(path); return e == nil }

func localCertificate(dir string) (string, string, error) {
	certPath, keyPath := filepath.Join(dir, "localhost-cert.pem"), filepath.Join(dir, "localhost-key.pem")
	certExists, keyExists := exists(certPath), exists(keyPath)
	if certExists != keyExists {
		return "", "", errors.New("only one local TLS certificate file exists; provide -cert and -key or repair the demo state")
	}
	if certExists {
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return "", "", fmt.Errorf("load local TLS certificate: %w", err)
		}
		if len(pair.Certificate) == 0 {
			return "", "", errors.New("local TLS certificate is empty")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || leaf.VerifyHostname("localhost") != nil {
			return "", "", errors.New("saved local certificate is not valid for localhost; provide -cert and -key")
		}
		return certPath, keyPath, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err = writeExclusive(keyPath, keyPEM, 0600); err != nil {
		return "", "", err
	}
	if err = writeExclusive(certPath, certPEM, 0600); err != nil {
		_ = os.Remove(keyPath)
		return "", "", err
	}
	return certPath, keyPath, nil
}
