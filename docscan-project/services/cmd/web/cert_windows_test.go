//go:build windows

package main

// Windows: сертифікат у сховищі сертифікатів, ключ CNG без права експорту. Тести працюють зі сховищем ПОТОЧНОГО
// користувача (Cert:\CurrentUser\My, ключ користувача) — без прав адміністратора і не чіпаючи сховище комп'ютера;
// наші сертифікати й ключі прибираються після тестів.

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestMain(m *testing.M) {
	certs = winCertStore{machine: false}
	code := m.Run()
	clearTestCerts()
	os.Exit(code)
}

// clearTestCerts — сховище одне на всі тести (на відміну від тек t.TempDir): кожен тест починає без наших
// сертифікатів, як на чистому ПК (testPaths).
func clearTestCerts() {
	if store, err := (winCertStore{machine: false}).open(); err == nil {
		cs := ours(store)
		for _, sc := range cs {
			remove(sc)
		}
		freeAll(cs)
		windows.CertCloseStore(store, 0)
	}
}

func TestCertStoreKey(t *testing.T) {
	p := testPaths(t)
	os.WriteFile(p.keyPEM(), []byte("old key"), 0o600) // файли версій до 2026-12 — геть
	thumb, made, err := ensureCert(p, time.Now())
	if err != nil || !made {
		t.Fatalf("ensureCert: %v %v", made, err)
	}
	if fileExists(p.keyPEM()) || !fileExists(p.certDER()) {
		t.Fatal("key.pem must be removed, cert.cer written")
	}
	if th2, made2, err := ensureCert(p, time.Now()); err != nil || made2 || th2 != thumb {
		t.Fatalf("a valid certificate must be kept: %v %v", made2, err)
	}
	c, err := certs.load(p)
	if err != nil {
		t.Fatal(err)
	}
	k := c.PrivateKey.(*cngKey)
	// приватну частину ключа експортувати не можна
	buf := make([]byte, 256)
	var n uint32
	if ncall(procExportKey, k.h, 0, ptr(unsafe.Pointer(utf16Ptr("ECCPRIVATEBLOB"))), 0, ptr(unsafe.Pointer(&buf[0])), 256, ptr(unsafe.Pointer(&n)), 0) == nil {
		t.Fatal("the private key is exportable")
	}
	// підпис CNG перевіряється публічним ключем сертифіката
	digest := make([]byte, 32)
	digest[0] = 1
	sig, err := k.Sign(nil, digest, nil)
	if err != nil || !ecdsa.VerifyASN1(c.Leaf.PublicKey.(*ecdsa.PublicKey), digest, sig) {
		t.Fatalf("CNG signature: %v", err)
	}
	// TLS з цим ключем: рукостискання проходить
	srv, cl := tlsPipe(t, c)
	if err := cl.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	cl.Close()
	srv.Close()
	// близько до кінця строку — новий сертифікат, старий з ключем — геть
	if _, made3, err := ensureCert(p, time.Now().Add(certLife-30*24*time.Hour)); err != nil || !made3 {
		t.Fatalf("an expiring certificate must be replaced: %v", err)
	}
	store, _ := (winCertStore{machine: false}).open()
	defer windows.CertCloseStore(store, 0)
	cs := ours(store)
	defer freeAll(cs)
	if len(cs) != 1 {
		t.Fatalf("%d DocScan certificates in the store (expected 1)", len(cs))
	}
}

// tlsPipe — TLS-сервер з сертифікатом c і клієнт, що довіряє лише йому.
func tlsPipe(_ *testing.T, c tls.Certificate) (*tls.Conn, *tls.Conn) {
	a, b := net.Pipe()
	srv := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{c}})
	go srv.Handshake()
	pool := x509.NewCertPool()
	pool.AddCert(c.Leaf)
	return srv, tls.Client(b, &tls.Config{RootCAs: pool, ServerName: WebName})
}

func TestSplitLogonName(t *testing.T) {
	for _, c := range []struct{ in, user, domain string }{
		{"anna", "anna", "."},
		{`.\anna`, "anna", "."},
		{`PC-01\anna`, "anna", "PC-01"},
		{"anna@example.org", "anna@example.org", ""},
	} {
		if u, d := splitLogonName(c.in); u != c.user || d != c.domain {
			t.Errorf("%q -> %q %q", c.in, u, d)
		}
	}
}
