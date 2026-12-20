//go:build !windows

package main

// Не Windows (тести, розробка): сертифікат і ключ — файли web\cert.pem / key.pem. На Windows — сховище сертифікатів
// (cert_windows.go).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"time"
)

type fileCertStore struct{}

func newCertStore() certStore { return fileCertStore{} }

func (fileCertStore) ensure(p paths, now time.Time) (string, bool, error) {
	if b, err := os.ReadFile(p.certPEM()); err == nil && fileExists(p.keyPEM()) {
		if c := parseCert(b); certKeep(c, now) {
			return thumbprint(c.Raw), false, writeCertDER(p, c.Raw)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", false, err
	}
	tpl := certTemplate(now)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", false, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", false, err
	}
	for _, f := range []struct {
		path string
		b    []byte
		mode os.FileMode
	}{
		{p.keyPEM(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600},
		{p.certPEM(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644},
		{p.certDER(), der, 0o644},
	} {
		if err := writeFileAtomic(f.path, f.b, f.mode); err != nil {
			return "", false, err
		}
	}
	return thumbprint(der), true, nil
}

func (fileCertStore) load(p paths) (tls.Certificate, error) {
	return tls.LoadX509KeyPair(p.certPEM(), p.keyPEM())
}

func parseCert(pemBytes []byte) *x509.Certificate {
	if blk, _ := pem.Decode(pemBytes); blk != nil {
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			return c
		}
	}
	return nil
}
