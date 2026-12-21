package main

// Сертифікат HTTPS вебу: самопідписаний, НЕ CA (не може підписати інші сертифікати), лише для docscan.localhost
// (WebName) / localhost / 127.0.0.1 / ::1. Де живуть сертифікат і ключ:
//   - Windows (cert_windows.go): сховище сертифікатів комп'ютера (Cert:\LocalMachine\My), ключ — CNG (Microsoft
//     Software Key Storage Provider) без права експорту: файлом не лежить і не копіюється;
//   - не Windows (cert_files.go): файли cert.pem / key.pem — лише для тестів і розробки.
// Публічна частина — завжди у web\cert.cer: install.ps1 кладе її в довірені кореневі Windows (Cert:\LocalMachine\Root),
// щоб браузер не попереджав; uninstall.ps1 прибирає.

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// CertCN — ім'я в сертифікаті (за ним install.ps1 / uninstall.ps1 і cert_windows.go знаходять наші копії).
const CertCN = "DocScan Web 127.0.0.1"

const (
	certLife  = 5 * 365 * 24 * time.Hour
	certRenew = 90 * 24 * time.Hour // менше — новий сертифікат під час встановлення
)

// certStore — сховище сертифіката і ключа (cert_windows.go / cert_files.go).
type certStore interface {
	// ensure — сертифікат є і дійсний ще certRenew — лишити; інакше новий (старі наші — геть). Пише web\cert.cer.
	// Повертає SHA-1 відбиток (як у Windows) і чи сертифікат новий.
	ensure(p paths, now time.Time) (thumb string, made bool, err error)
	// load — сертифікат з ключем для TLS.
	load(p paths) (tls.Certificate, error)
}

// certs — сховище цієї ОС (тести Windows підставляють сховище поточного користувача).
var certs = newCertStore()

func ensureCert(p paths, now time.Time) (string, bool, error) { return certs.ensure(p, now) }

// certTemplate — новий сертифікат вебу.
func certTemplate(now time.Time) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	host, _ := os.Hostname()
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: CertCN, Organization: []string{"DocScan"}, OrganizationalUnit: []string{host}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{WebName, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
}

// certKeep — сертифікат можна лишити: вже дійсний (не з датою початку в майбутньому — браузер його відкине), дійсний
// ще certRenew і має ім'я WebName (сертифікати до 2026-12 — без нього).
func certKeep(c *x509.Certificate, now time.Time) bool {
	return c != nil &&
		!now.Before(c.NotBefore) &&
		c.NotAfter.Sub(now) > certRenew &&
		c.VerifyHostname(WebName) == nil
}

// writeCertDER — публічна частина для install.ps1 (довірені кореневі), якщо її ще немає або вона інша.
func writeCertDER(p paths, der []byte) error {
	if b, err := os.ReadFile(p.certDER()); err == nil && string(b) == string(der) {
		return nil
	}
	return writeFileAtomic(p.certDER(), der, 0o644)
}

// certNotAfter — до коли дійсний сертифікат з web\cert.cer (нуль — немає або зламаний).
func certNotAfter(p paths) time.Time {
	b, err := os.ReadFile(p.certDER())
	if err != nil {
		return time.Time{}
	}
	c, err := x509.ParseCertificate(b)
	if err != nil {
		return time.Time{}
	}
	return c.NotAfter
}

func thumbprint(der []byte) string {
	h := sha1.Sum(der) // відбиток сертифіката у Windows — SHA-1 (лише ідентифікатор, не перевірка)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}
