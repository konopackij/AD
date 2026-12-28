package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	rootPath := flag.String("root", "", "pinned root certificate PEM")
	issuerPath := flag.String("issuer", "", "issuing CA certificate PEM")
	certPath := flag.String("cert", "", "leaf certificate PEM")
	crlPath := flag.String("crl", "", "current CRL DER or PEM")
	team := flag.String("team", "", "expected team id")
	expectedSubject := flag.String("expected-subject", "", "optional expected server-derived common name")
	flag.Parse()
	if *rootPath == "" || *issuerPath == "" || *certPath == "" || *crlPath == "" || *team == "" {
		fmt.Fprintln(os.Stderr, "usage: pki-verify --root FILE --issuer FILE --cert FILE --crl FILE --team ID [--expected-subject CN]")
		os.Exit(2)
	}
	if e := verify(*rootPath, *issuerPath, *certPath, *crlPath, *team, *expectedSubject, time.Now()); e != nil {
		fmt.Fprintln(os.Stderr, "verification failed:", e)
		os.Exit(1)
	}
	fmt.Println("certificate verified (chain, clientAuth, team, time and CRL)")
}
func cert(path string) (*x509.Certificate, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(p.Bytes)
}
func verify(rp, ip, cp, crlp, team, expectedSubject string, now time.Time) error {
	root, e := cert(rp)
	if e != nil {
		return e
	}
	issuer, e := cert(ip)
	if e != nil {
		return e
	}
	leaf, e := cert(cp)
	if e != nil {
		return e
	}
	if !root.IsCA || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("invalid CA profile")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	inter.AddCert(issuer)
	if _, e = issuer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); e != nil {
		return e
	}
	if leaf.IsCA || !now.Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return errors.New("leaf outside validity or is CA")
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || (expectedSubject != "" && leaf.Subject.CommonName != expectedSubject) {
		return errors.New("leaf key usage or expected subject invalid")
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return e
	}
	if len(leaf.URIs) != 1 || !expectedTeam(leaf.URIs[0], team) {
		return errors.New("foreign team certificate")
	}
	raw, e := os.ReadFile(crlp)
	if e != nil {
		return e
	}
	block, _ := pem.Decode(raw)
	if block != nil {
		raw = block.Bytes
	}
	list, e := x509.ParseRevocationList(raw)
	if e != nil {
		return e
	}
	if e = list.CheckSignatureFrom(issuer); e != nil {
		return e
	}
	if now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		return errors.New("CRL stale or not yet valid")
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return errors.New("certificate revoked")
		}
	}
	for _, entry := range list.RevokedCertificates {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return errors.New("certificate revoked")
		}
	}
	return nil
}
func expectedTeam(u *url.URL, team string) bool {
	return u.Scheme == "urn" && strings.HasPrefix(u.Opaque, "zenit:team:"+team+":subject:")
}
