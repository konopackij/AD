package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func main() {
	team := flag.String("team", "", "team identifier")
	dir := flag.String("dir", "", "offline output directory; protect root-key.pem")
	flag.Parse()
	if *team == "" || *dir == "" {
		fmt.Fprintln(os.Stderr, "usage: pki-provision --team TEAM --dir OFFLINE_DIR")
		os.Exit(2)
	}
	if err := provision(*team, *dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("PKI provisioning complete (root private key remains in the specified offline directory)")
}

func provision(team, dir string) error {
	if len(team) > 64 {
		return errors.New("team identifier too long")
	}
	paths := map[string]string{"root.pem": "root cert", "root-key.pem": "root key", "issuer.pem": "issuer cert", "issuer-key.pem": "issuer key"}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	any, all := false, true
	for name := range paths {
		_, e := os.Stat(filepath.Join(dir, name))
		if e == nil {
			any = true
		} else {
			all = false
		}
	}
	if all { 
		root, e := readCert(filepath.Join(dir, "root.pem"))
		if e != nil {
			return e
		}
		issuer, e := readCert(filepath.Join(dir, "issuer.pem"))
		if e != nil {
			return e
		}
		rootKey, e := readKey(filepath.Join(dir, "root-key.pem"))
		if e != nil {
			return errors.New("existing root key is invalid")
		}
		issuerKey, e := readKey(filepath.Join(dir, "issuer-key.pem"))
		if e != nil {
			return errors.New("existing issuer key is invalid")
		}
		if !root.IsCA || root.CheckSignatureFrom(root) != nil || !issuer.IsCA || issuer.CheckSignatureFrom(root) != nil ||
			!samePublicKey(root.PublicKey, rootKey.Public()) || !samePublicKey(issuer.PublicKey, issuerKey.Public()) || samePublicKey(rootKey.Public(), issuerKey.Public()) {
			return errors.New("existing PKI files do not form a valid CA chain")
		}
		return nil
	}
	if any {
		return errors.New("partial PKI provisioning exists; use a new versioned directory for rotation")
	}
	rootKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	issuerKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootT := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "ZENIT ID Root " + team}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(20, 0, 0), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1, MaxPathLenZero: false, SubjectKeyId: []byte{}}
	rootDER, e := x509.CreateCertificate(rand.Reader, rootT, rootT, rootKey.Public(), rootKey)
	if e != nil {
		return e
	}
	root, e := x509.ParseCertificate(rootDER)
	if e != nil {
		return e
	}
	issuerT := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "ZENIT ID Issuing " + team}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(5, 0, 0), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true, SubjectKeyId: []byte{}, AuthorityKeyId: root.SubjectKeyId}
	issuerDER, e := x509.CreateCertificate(rand.Reader, issuerT, root, issuerKey.Public(), rootKey)
	if e != nil {
		return e
	}
	outputs := map[string][]byte{"root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), "issuer.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})}
	for name, key := range map[string]*ecdsa.PrivateKey{"root-key.pem": rootKey, "issuer-key.pem": issuerKey} {
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return e
		}
		outputs[name] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	}
	for name, data := range outputs {
		mode := os.FileMode(0644)
		if name == "root-key.pem" || name == "issuer-key.pem" {
			mode = 0600
		}
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if e != nil {
			return e
		}
		if _, e = f.Write(data); e != nil {
			f.Close()
			return e
		}
		if e = f.Close(); e != nil {
			return e
		}
		_ = os.Chmod(filepath.Join(dir, name), mode)
	}
	return nil
}
func serial() *big.Int {
	n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if e != nil {
		panic(e)
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}
func readCert(path string) (*x509.Certificate, error) {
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
func readKey(path string) (crypto.Signer, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("invalid key PEM")
	}
	v, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return nil, e
	}
	s, ok := v.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key is not a signer")
	}
	return s, nil
}
func samePublicKey(a, b any) bool {
	x, e := x509.MarshalPKIXPublicKey(a)
	if e != nil {
		return false
	}
	y, e := x509.MarshalPKIXPublicKey(b)
	return e == nil && string(x) == string(y)
}
