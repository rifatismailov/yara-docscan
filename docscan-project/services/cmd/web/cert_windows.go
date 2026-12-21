//go:build windows

package main

// Windows: сертифікат вебу — у сховищі сертифікатів комп'ютера (Cert:\LocalMachine\My, видно в certlm.msc), ключ —
// ECDSA P-256 у CNG (Microsoft Software Key Storage Provider, ключ комп'ютера) БЕЗ права експорту: файлом не лежить,
// скопіювати його не можна, підписує сама Windows (NCryptSignHash). Ключ і сертифікат пов'язані властивістю
// CERT_KEY_PROV_INFO; ім'я ключа — DocScanWeb-<серійний номер>. Старі копії (за CertCN) видаляються разом із ключами,
// старі файли key.pem / cert.pem (до 2026-12) — теж.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	keyProvider          = "Microsoft Software Key Storage Provider"
	ncryptMachineKeyFlag = 0x20       // NCRYPT_MACHINE_KEY_FLAG (= CRYPT_MACHINE_KEYSET у CRYPT_KEY_PROV_INFO)
	ncryptSilentFlag     = 0x40       // NCRYPT_SILENT_FLAG: без вікон
	ncryptPersistFlag    = 0x80000000 // NCRYPT_PERSIST_FLAG
	certKeyProvInfoProp  = 2          // CERT_KEY_PROV_INFO_PROP_ID
	eccP256PublicMagic   = 0x31534345 // BCRYPT_ECDSA_PUBLIC_P256_MAGIC ("ECS1")
)

var (
	ncrypt                  = windows.NewLazySystemDLL("ncrypt.dll")
	procOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procSetProperty         = ncrypt.NewProc("NCryptSetProperty")
	procFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procExportKey           = ncrypt.NewProc("NCryptExportKey")
	procSignHash            = ncrypt.NewProc("NCryptSignHash")
	procDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procFreeObject          = ncrypt.NewProc("NCryptFreeObject")
	procSetCertContextProp  = windows.NewLazySystemDLL("crypt32.dll").NewProc("CertSetCertificateContextProperty")
	errNoCertInStore        = errors.New("no DocScan web certificate in the Windows certificate store (install.ps1 creates it: docscan-web.exe -InitTLS)")
	utf16Ptr                = func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	ptr                     = func(p unsafe.Pointer) uintptr { return uintptr(p) }
)

// ncall — виклик функції NCrypt: результат — SECURITY_STATUS (0 — успіх).
func ncall(p *windows.LazyProc, args ...uintptr) error {
	if r, _, _ := p.Call(args...); r != 0 {
		return fmt.Errorf("%s: 0x%08X", p.Name, uint32(r))
	}
	return nil
}

// winCertStore — machine: сховище комп'ютера і ключ комп'ютера (служба SYSTEM); false — поточного користувача (тести).
type winCertStore struct{ machine bool }

func newCertStore() certStore { return winCertStore{machine: true} }

func (st winCertStore) keyFlags() uintptr {
	if st.machine {
		return ncryptMachineKeyFlag
	}
	return 0
}

func (st winCertStore) open() (windows.Handle, error) {
	loc := uint32(windows.CERT_SYSTEM_STORE_CURRENT_USER)
	if st.machine {
		loc = windows.CERT_SYSTEM_STORE_LOCAL_MACHINE
	}
	return windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, loc, ptr(unsafe.Pointer(utf16Ptr("My"))))
}

// storeCert — наш сертифікат у сховищі (контекст — копія, звільняє free).
type storeCert struct {
	ctx *windows.CertContext
	c   *x509.Certificate
}

// ours — усі наші сертифікати у сховищі (за CertCN), найновіший (за строком дії) — перший.
func ours(store windows.Handle) []storeCert {
	var out []storeCert
	var ctx *windows.CertContext
	for {
		var err error
		if ctx, err = windows.CertEnumCertificatesInStore(store, ctx); err != nil || ctx == nil {
			break
		}
		der := bytes.Clone(unsafe.Slice(ctx.EncodedCert, ctx.Length))
		c, err := x509.ParseCertificate(der)
		if err != nil || c.Subject.CommonName != CertCN {
			continue
		}
		sc := storeCert{windows.CertDuplicateCertificateContext(ctx), c}
		i := 0
		for i < len(out) && out[i].c.NotAfter.After(c.NotAfter) {
			i++
		}
		out = append(out[:i], append([]storeCert{sc}, out[i:]...)...)
	}
	return out
}

func freeAll(cs []storeCert) {
	for _, sc := range cs {
		windows.CertFreeCertificateContext(sc.ctx)
	}
}

// certKey — ключ CNG сертифіката зі сховища.
func certKey(ctx *windows.CertContext) (uintptr, error) {
	var h windows.Handle
	var spec uint32
	var own bool
	if err := windows.CryptAcquireCertificatePrivateKey(ctx, windows.CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG|windows.CRYPT_ACQUIRE_SILENT_FLAG,
		nil, &h, &spec, &own); err != nil {
		return 0, err
	}
	return uintptr(h), nil
}

// remove — сертифікат зі сховища разом із його ключем.
func remove(sc storeCert) {
	if h, err := certKey(sc.ctx); err == nil {
		ncall(procDeleteKey, h, 0) // звільняє і h
	}
	windows.CertDeleteCertificateFromStore(windows.CertDuplicateCertificateContext(sc.ctx))
}

func (st winCertStore) ensure(p paths, now time.Time) (string, bool, error) {
	store, err := st.open()
	if err != nil {
		return "", false, fmt.Errorf("certificate store: %v", err)
	}
	defer windows.CertCloseStore(store, 0)
	cs := ours(store)
	defer freeAll(cs)
	for i, sc := range cs {
		if !certKeep(sc.c, now) {
			continue
		}
		h, err := certKey(sc.ctx)
		if err != nil {
			continue // ключ зник — цей сертифікат не годиться
		}
		ncall(procFreeObject, h)
		for j, old := range cs { // зайві копії (невдалі встановлення) — геть
			if j != i {
				remove(old)
			}
		}
		removeLegacyFiles(p)
		return thumbprint(sc.c.Raw), false, writeCertDER(p, sc.c.Raw)
	}
	tpl := certTemplate(now)
	name := fmt.Sprintf("DocScanWeb-%x", tpl.SerialNumber.Bytes()[:8])
	key, err := st.newKey(name)
	if err != nil {
		return "", false, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.pub, key)
	if err == nil {
		err = st.add(store, der, name)
	}
	if err != nil {
		ncall(procDeleteKey, key.h, 0) // звільняє і дескриптор
		return "", false, err
	}
	ncall(procFreeObject, key.h) // ключ лишається у сховищі, дескриптор більше не потрібен
	for _, old := range cs {
		remove(old)
	}
	removeLegacyFiles(p)
	return thumbprint(der), true, writeCertDER(p, der)
}

func (st winCertStore) load(p paths) (tls.Certificate, error) {
	store, err := st.open()
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("certificate store: %v", err)
	}
	defer windows.CertCloseStore(store, 0)
	cs := ours(store)
	defer freeAll(cs)
	now := time.Now()
	for _, sc := range cs {
		pub, ok := sc.c.PublicKey.(*ecdsa.PublicKey)
		if !ok ||
			now.Before(sc.c.NotBefore) ||
			now.After(sc.c.NotAfter) ||
			sc.c.VerifyHostname(WebName) != nil {
			continue
		}
		h, err := certKey(sc.ctx)
		if err != nil {
			continue
		}
		// ключ відкритий до кінця роботи служби: ним підписується кожне TLS-з'єднання
		return tls.Certificate{Certificate: [][]byte{sc.c.Raw}, PrivateKey: &cngKey{h: h, pub: pub}, Leaf: sc.c}, nil
	}
	return tls.Certificate{}, errNoCertInStore
}

// newKey — новий ключ ECDSA P-256 у CNG, без права експорту.
func (st winCertStore) newKey(name string) (*cngKey, error) {
	var prov uintptr
	if err := ncall(procOpenStorageProvider, ptr(unsafe.Pointer(&prov)), ptr(unsafe.Pointer(utf16Ptr(keyProvider))), 0); err != nil {
		return nil, err
	}
	defer ncall(procFreeObject, prov)
	var h uintptr
	if err := ncall(procCreatePersistedKey, prov, ptr(unsafe.Pointer(&h)), ptr(unsafe.Pointer(utf16Ptr("ECDSA_P256"))),
		ptr(unsafe.Pointer(utf16Ptr(name))), 0, st.keyFlags()); err != nil {
		return nil, err
	}
	// Export Policy = 0: експорт заборонено (і так за замовчуванням — явно, щоб не залежати від налаштувань KSP)
	var policy uint32
	err := ncall(procSetProperty, h, ptr(unsafe.Pointer(utf16Ptr("Export Policy"))), ptr(unsafe.Pointer(&policy)), 4, ncryptPersistFlag|ncryptSilentFlag)
	if err == nil {
		err = ncall(procFinalizeKey, h, ncryptSilentFlag)
	}
	var pub *ecdsa.PublicKey
	if err == nil {
		pub, err = exportPublic(h)
	}
	if err != nil {
		ncall(procDeleteKey, h, 0)
		return nil, err
	}
	return &cngKey{h: h, pub: pub}, nil
}

// exportPublic — публічна частина ключа (вона експортується завжди): BCRYPT_ECCKEY_BLOB {magic, cbKey} + X + Y.
func exportPublic(h uintptr) (*ecdsa.PublicKey, error) {
	buf := make([]byte, 8+2*32)
	var n uint32
	if err := ncall(procExportKey, h, 0, ptr(unsafe.Pointer(utf16Ptr("ECCPUBLICBLOB"))), 0,
		ptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), ptr(unsafe.Pointer(&n)), 0); err != nil {
		return nil, err
	}
	if n != uint32(len(buf)) || binary.LittleEndian.Uint32(buf) != eccP256PublicMagic || binary.LittleEndian.Uint32(buf[4:]) != 32 {
		return nil, errors.New("NCryptExportKey: not an ECDSA P-256 public key")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(buf[8:40]), Y: new(big.Int).SetBytes(buf[40:72])}, nil
}

// cryptKeyProvInfo — CRYPT_KEY_PROV_INFO: де ключ сертифіката (CNG: тип провайдера 0, KeySpec 0).
type cryptKeyProvInfo struct {
	ContainerName *uint16
	ProvName      *uint16
	ProvType      uint32
	Flags         uint32
	ProvParam     uint32
	ProvParams    uintptr
	KeySpec       uint32
}

// add — сертифікат у сховище, пов'язаний із ключем name.
func (st winCertStore) add(store windows.Handle, der []byte, name string) error {
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(ctx)
	var stored *windows.CertContext
	if err := windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, &stored); err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(stored)
	info := cryptKeyProvInfo{ContainerName: utf16Ptr(name), ProvName: utf16Ptr(keyProvider), Flags: uint32(st.keyFlags())}
	if r, _, e := procSetCertContextProp.Call(ptr(unsafe.Pointer(stored)), certKeyProvInfoProp, 0, ptr(unsafe.Pointer(&info))); r == 0 {
		windows.CertDeleteCertificateFromStore(windows.CertDuplicateCertificateContext(stored))
		return fmt.Errorf("CertSetCertificateContextProperty: %v", e)
	}
	return nil
}

// removeLegacyFiles — ключ і сертифікат файлами (версії до 2026-12): тепер вони в сховищі Windows.
func removeLegacyFiles(p paths) {
	os.Remove(p.keyPEM())
	os.Remove(p.certPEM())
}

// cngKey — ключ CNG як crypto.Signer (для x509 і TLS): підписує Windows, сам ключ у програму не потрапляє.
type cngKey struct {
	mu  sync.Mutex // один підпис за раз на дескриптор
	h   uintptr
	pub *ecdsa.PublicKey
}

func (k *cngKey) Public() crypto.PublicKey { return k.pub }

// Sign — digest уже хешований (TLS / x509); NCryptSignHash повертає r||s, Go чекає ASN.1 SEQUENCE {r, s}.
func (k *cngKey) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	if len(digest) == 0 {
		return nil, errors.New("sign: empty digest")
	}
	sig := make([]byte, 64)
	var n uint32
	k.mu.Lock()
	err := ncall(procSignHash, k.h, 0, ptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		ptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), ptr(unsafe.Pointer(&n)), ncryptSilentFlag)
	k.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n != 64 {
		return nil, fmt.Errorf("NCryptSignHash: %d bytes (expected 64)", n)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
}
