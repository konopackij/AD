package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	csrPath := flag.String("csr", "", "CSR PEM output path")
	keyPath := flag.String("key", "", "user private key path")
	subject := flag.String("subject", "Untrusted requested name", "demonstration CSR subject (server ignores it)")
	flag.Parse()
	if *csrPath == "" || *keyPath == "" {
		fmt.Fprintln(os.Stderr, "usage: pki-csr --csr FILE --key FILE")
		os.Exit(2)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		fatal(e)
	}
	csrDER, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: *subject}}, key)
	if e != nil {
		fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		fatal(e)
	}
	if e = os.MkdirAll(filepath.Dir(*csrPath), 0700); e != nil {
		fatal(e)
	}
	if e = os.MkdirAll(filepath.Dir(*keyPath), 0700); e != nil {
		fatal(e)
	}
	if e = writePrivateExclusive(*csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})); e != nil {
		fatal(e)
	}
	if e = writePrivateExclusive(*keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); e != nil {
		fatal(e)
	}
	fmt.Println("CSR and user-held key written")
}

func writePrivateExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err = f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return os.Chmod(path, 0600)
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
