// emtpctl performs offline credential changes; the service must release the
// journal lock first. Provisioning is an administrator operation, not login.
package main

import (
	"crypto/rand"
	"emtp"
	"emtp/checkpoint"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
)

func main() {
	path := flag.String("journal", "", "credential journal path")
	keyfile := flag.String("key-file", "", "private base64url key file")
	id := flag.String("id", "", "credential ID")
	principal := flag.String("principal", "", "account principal")
	var cf checkpoint.Flags
	cf.Register(flag.CommandLine)
	flag.Parse()
	anchor, anchorErr := cf.Config()
	if anchorErr != nil {
		log.Fatal(anchorErr)
	}
	if *path == "" || *keyfile == "" || flag.NArg() != 1 {
		log.Fatal("usage: emtpctl -journal PATH -key-file KEY [-id ID -principal PRINCIPAL] init|issue|revoke")
	}
	f, e := os.Open(*keyfile)
	if e != nil {
		log.Fatal(e)
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 128 {
		log.Fatal("invalid key file")
	}
	b := make([]byte, st.Size())
	n, e := io.ReadFull(f, b)
	f.Close()
	if e != nil || n != len(b) {
		log.Fatal("invalid key file")
	}
	k, e := emtp.Decode(strings.TrimSpace(string(b)), 32)
	clear(b)
	if e != nil {
		log.Fatal("invalid key")
	}
	defer clear(k)
	op := flag.Arg(0)
	if op != "init" && op != "issue" && op != "revoke" && op != "init-operations" {
		log.Fatal("unknown operation")
	}
	if op == "init-operations" {
		l, e := emtp.OpenOperationLedgerAnchored(*path, k, true, anchor)
		if e != nil {
			log.Fatal(e)
		}
		if e = l.Close(); e != nil {
			log.Fatal(e)
		}
		fmt.Println("operation journal created")
		return
	}
	s, e := emtp.OpenCredentialStoreAnchored(*path, k, op == "init", anchor)
	if e != nil {
		log.Fatal(e)
	}
	defer func() {
		if err := s.Close(); err != nil {
			log.Fatal(err)
		}
	}()
	switch op {
	case "init":
		fmt.Println("credential journal created")
	case "issue":
		secret := make([]byte, 32)
		defer clear(secret)
		if _, e = rand.Read(secret); e != nil {
			log.Fatal(e)
		}
		if e = s.Put(*id, *principal, secret); e != nil {
			log.Fatal(e)
		}
		fmt.Println(emtp.Encode(secret))
	case "revoke":
		if e = s.Revoke(*id); e != nil {
			log.Fatal(e)
		}
		fmt.Println("credential revoked")
	}
}
