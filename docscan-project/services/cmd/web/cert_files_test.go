//go:build !windows

package main

// Сертифікат файлами (не Windows): ім'я WebName, старий сертифікат без нього перевипускається.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
)

// clearTestCerts — файли сертифіката лежать у теці тесту (t.TempDir): прибирати нічого (Windows — cert_windows_test.go).
func clearTestCerts() {}

func TestCertWebName(t *testing.T) {
	p := testPaths(t)
	if _, _, err := ensureCert(p, time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p.certPEM())
	if c := parseCert(b); c == nil || c.VerifyHostname(WebName) != nil || c.VerifyHostname("x."+WebName) == nil {
		t.Fatal("the certificate must be valid for " + WebName + " only (not for its subdomains)")
	}
	// сертифікат старого формату (лише 127.0.0.1 / localhost), ще дійсний — має бути замінений
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: CertCN}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(certLife), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	os.WriteFile(p.certPEM(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	if _, made, err := ensureCert(p, time.Now()); err != nil || !made {
		t.Fatalf("an old certificate without %s must be replaced: made %v, %v", WebName, made, err)
	}
}
