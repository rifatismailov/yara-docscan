package main

// https://docscan.localhost/: сертифікат з цим ім'ям, старий сертифікат без нього перевипускається, Host-перевірка
// приймає наші імена лише на порту з'єднання, веб працює на двох портах і пише url.txt.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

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

func TestHostOK(t *testing.T) {
	s := &server{port: "8741"}
	for _, c := range []struct {
		host, port string
		ok         bool
	}{
		{"docscan.localhost", "443", true},
		{"DocScan.LocalHost", "443", true},
		{"docscan.localhost:443", "443", true},
		{"docscan.localhost:8741", "8741", true},
		{"127.0.0.1:8741", "8741", true},
		{"localhost:8741", "8741", true},
		{"[::1]:8741", "8741", true},
		{"127.0.0.1", "443", true},
		{"docscan.localhost", "8741", false}, // порт у Host не той, на який прийшло з'єднання
		{"docscan.localhost:443", "8741", false},
		{"evil.example:8741", "8741", false},
		{"evil.localhost", "443", false},
		{"docscan.localhost.evil.example", "443", false},
		{"", "443", false},
	} {
		if got := s.hostOK(c.host, c.port); got != c.ok {
			t.Errorf("hostOK(%q, %s) = %v, want %v", c.host, c.port, got, c.ok)
		}
	}
	if webURL("443") != "https://docscan.localhost/" || webURL("8741") != "https://docscan.localhost:8741/" {
		t.Fatal(webURL("443"), webURL("8741"))
	}
}

// TestServeTwoPorts — веб на двох портах (другий — замість 443), url.txt; зайнятий другий порт — веб працює на першому.
func TestServeTwoPorts(t *testing.T) {
	p := testPaths(t)
	if _, _, err := ensureCert(p, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := newInitialPassword(p, "127.0.0.1:8741"); err != nil {
		t.Fatal(err)
	}
	free := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		return l.Addr().String()
	}
	b, _ := os.ReadFile(p.certPEM())
	pool := x509.NewCertPool()
	pool.AddCert(parseCert(b))
	get := func(addr, host string) int {
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: strings.Split(host, ":")[0]},
			DialContext:     (&net.Dialer{}).DialContext}}
		req, _ := http.NewRequest("GET", "https://"+addr+"/login", nil)
		req.Host = host
		r, err := cl.Do(req)
		if err != nil {
			return -1
		}
		r.Body.Close()
		return r.StatusCode
	}
	wait := func(addr string) {
		for i := 0; i < 100; i++ {
			if c, err := net.Dial("tcp", addr); err == nil {
				c.Close()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("not listening: " + addr)
	}

	a1, a2 := free(), free()
	stop := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() { done <- serve(p, a1, a2, stop) }()
	wait(a1)
	wait(a2)
	_, p1, _ := net.SplitHostPort(a1)
	_, p2, _ := net.SplitHostPort(a2)
	if c := get(a2, WebName+":"+p2); c != 200 {
		t.Fatalf("%s on the second port: %d", WebName, c)
	}
	if c := get(a1, "127.0.0.1:"+p1); c != 200 {
		t.Fatalf("127.0.0.1 on the first port: %d", c)
	}
	if c := get(a1, WebName+":"+p2); c != http.StatusMisdirectedRequest {
		t.Fatalf("Host with the other port must be refused: %d", c)
	}
	u, _ := os.ReadFile(p.webURL())
	if strings.TrimSpace(string(u)) != webURL(p2) {
		t.Fatalf("url.txt %q, want %q", u, webURL(p2))
	}
	stop <- os.Interrupt
	<-done

	// другий порт зайнятий — веб на першому, url.txt з першим портом
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	a1 = free()
	go func() { done <- serve(p, a1, busy.Addr().String(), stop) }()
	wait(a1)
	_, p1, _ = net.SplitHostPort(a1)
	for i := 0; i < 50; i++ {
		if u, _ = os.ReadFile(p.webURL()); strings.TrimSpace(string(u)) == webURL(p1) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.TrimSpace(string(u)) != webURL(p1) {
		t.Fatalf("busy second port: url.txt %q, want %q", u, webURL(p1))
	}
	if c := get(a1, WebName+":"+p1); c != 200 {
		t.Fatalf("%s on the first port: %d", WebName, c)
	}
	stop <- os.Interrupt
	<-done
}
