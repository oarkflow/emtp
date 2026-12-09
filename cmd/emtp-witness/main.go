// emtp-witness is an independent monotonic checkpoint service. Deploy on a
// separate administrative/storage domain, not the protected application host.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"emtp"
	"emtp/checkpoint"
	"emtp/witness"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func secret(path string) []byte {
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 128 || st.Mode().Perm()&0077 != 0 {
		log.Fatal("invalid witness key file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		log.Fatal(e)
	}
	defer clear(b)
	k, e := emtp.Decode(strings.TrimSpace(string(b)), 32)
	if e != nil {
		log.Fatal(e)
	}
	return k
}
func main() {
	path := flag.String("journal", "", "witness state journal")
	key := flag.String("key-file", "", "independent witness journal key")
	addr := flag.String("addr", "127.0.0.1:9443", "TLS address")
	cert := flag.String("cert", "", "server certificate")
	tlskey := flag.String("key", "", "server TLS private key")
	ca := flag.String("client-ca", "", "dedicated client CA PEM")
	acl := flag.String("acl", "", "JSON DNS SAN to stream IDs map")
	stream := flag.String("stream", "", "offline inspection/release stream")
	owner := flag.String("owner", "", "expected owner for offline recovery")
	fenced := flag.Bool("confirm-externally-fenced", false, "confirm previous host and all copies cannot serve requests")
	flag.Parse()
	if *path == "" || *key == "" || flag.NArg() != 1 {
		log.Fatal("usage: emtp-witness [flags] init|serve|inspect|release-fenced")
	}
	op := flag.Arg(0)
	if op != "init" && op != "serve" && op != "inspect" && op != "release-fenced" {
		log.Fatal("invalid command")
	}
	k := secret(*key)
	defer clear(k)
	s, e := witness.Open(*path, k, op == "init")
	if e != nil {
		log.Fatal(e)
	}
	defer s.Close()
	switch op {
	case "init":
		fmt.Println("witness initialized")
		return
	case "inspect", "release-fenced":
		h, o, ok := s.Inspect(*stream)
		if !ok {
			log.Fatal("unknown stream")
		}
		if op == "inspect" {
			fmt.Printf("sequence=%d digest=%x owner=%s\n", h.Sequence, h.Digest, o)
			return
		}
		if !*fenced || o == "" || o != *owner {
			log.Fatal("explicit external fencing confirmation and exact owner required")
		}
		if e = s.Apply(context.Background(), checkpoint.Request{Action: "release", Stream: *stream, Owner: o, Previous: h}); e != nil {
			log.Fatal(e)
		}
		fmt.Println("ownership released; only an exact-head journal can acquire")
		return
	}
	pem, e := os.ReadFile(*ca)
	if e != nil {
		log.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid client CA")
	}
	raw, e := os.ReadFile(*acl)
	if e != nil {
		log.Fatal(e)
	}
	grants := map[string][]string{}
	if json.Unmarshal(raw, &grants) != nil || len(grants) == 0 {
		log.Fatal("invalid witness ACL")
	}
	for name, ids := range grants {
		if name == "" || len(ids) == 0 {
			log.Fatal("invalid witness ACL")
		}
		for _, id := range ids {
			if !checkpoint.ValidID(id) {
				log.Fatal("invalid stream")
			}
		}
	}
	srv := &http.Server{Addr: *addr, Handler: witness.Handler(s, grants), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			_ = srv.Close()
		}
	}()
	e = srv.ListenAndServeTLS(*cert, *tlskey)
	stop()
	<-done
	if e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
