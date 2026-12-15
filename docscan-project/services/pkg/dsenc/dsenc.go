// Package dsenc — зашифроване сховище DocScan (AES-256-GCM, ключ вшитий у DocScan).
//
// Навіщо: пакет правил (.yar), скомпільовані правила (rules.yarc), карантин (*.docscan-bak) і сховище коду
// макросів / звітів про об'єкти містять сигнатури та шкідливий вміст відкритим текстом — антивірус на ПК
// спрацьовує на них. Зашифровані, вони читаються лише DocScan-ом (у пам'яті). Це НЕ секретність (правила
// вендорів публічні, ключ — у програмах) і НЕ цілісність пакета правил (її дає підпис ed25519).
//
// Формат файлу: "DSENC\x01\r\n" (8 байт) | nonce (12) | шифротекст | тег GCM (16); магія — додаткові
// автентифіковані дані. Той самий формат і ключ — libyara/modules/docscan/dsenc.c (yara64 / yarac).
package dsenc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Magic — початок зашифрованого файлу.
const Magic = "DSENC\x01\r\n"

// Overhead — на скільки зашифрований файл більший за вміст.
const Overhead = len(Magic) + 12 + 16

// той самий ключ, що й у libyara/modules/docscan/dsenc.c
var key = [32]byte{
	0xf1, 0x9a, 0x3a, 0x5f, 0x1e, 0xf9, 0xa3, 0xb6, 0x67, 0x37, 0x1d, 0xfb, 0x24, 0x28, 0x98, 0xe8,
	0x38, 0x53, 0x0a, 0x79, 0x30, 0x94, 0xd4, 0x36, 0x84, 0x98, 0xa9, 0x53, 0xab, 0x2d, 0x99, 0xdd}

// ErrDamaged — не розшифровується (пошкоджений, інший ключ, обрізаний).
var ErrDamaged = errors.New("dsenc: damaged or not a DocScan encrypted file")

func aead() cipher.AEAD {
	b, _ := aes.NewCipher(key[:])
	g, _ := cipher.NewGCM(b)
	return g
}

// Is — b починається з магії зашифрованого файлу.
func Is(b []byte) bool { return bytes.HasPrefix(b, []byte(Magic)) }

// Seal — зашифрувати.
func Seal(plain []byte) []byte {
	out := make([]byte, len(Magic)+12, len(plain)+Overhead)
	copy(out, Magic)
	if _, err := io.ReadFull(rand.Reader, out[len(Magic):]); err != nil {
		panic("dsenc: no randomness: " + err.Error())
	}
	return aead().Seal(out, out[len(Magic):], plain, []byte(Magic))
}

// Open — розшифрувати зашифрований файл (ErrDamaged — не наш формат або пошкоджений).
func Open(b []byte) ([]byte, error) {
	if !Is(b) || len(b) < Overhead {
		return nil, ErrDamaged
	}
	p, err := aead().Open(nil, b[len(Magic):len(Magic)+12], b[len(Magic)+12:], []byte(Magic))
	if err != nil {
		return nil, ErrDamaged
	}
	return p, nil
}

// Plain — вміст: розшифрований, якщо зашифрований, інакше як є (старі файли до шифрування).
func Plain(b []byte) ([]byte, error) {
	if Is(b) {
		return Open(b)
	}
	return b, nil
}

// ReadFile — файл, розшифрований за потреби.
func ReadFile(p string) ([]byte, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return Plain(b)
}

// WriteFile — записати зашифрованим (через тимчасовий файл поруч: відкритого вмісту на диску немає ніколи).
func WriteFile(p string, plain []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(Seal(plain))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), perm)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// IsRuleFile — файл теки правил, що шифрується: усе, крім документації (LICENSE*, *.txt, *.md) і
// прихованих файлів. Правила бувають .yar, .yara, .rule — підключаються з file-index.yar.
func IsRuleFile(name string) bool {
	n := strings.ToLower(filepath.Base(name))
	return !strings.HasPrefix(n, ".") && !strings.HasPrefix(n, "license") &&
		!strings.HasSuffix(n, ".txt") && !strings.HasSuffix(n, ".md")
}

// EncryptRules — кожен файл правил теки dir (IsRuleFile) зашифрувати на місці; уже зашифровані пропускаються.
// Повертає кількість зашифрованих.
func EncryptRules(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() || !IsRuleFile(p) {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil || Is(b) {
			return err
		}
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if err := WriteFile(p, b, st.Mode().Perm()); err != nil {
			return err
		}
		n++
		return nil
	})
	return n, err
}

// ClearRules — файли правил теки dir, що лишились відкритими (для перевірки пакета: має бути порожньо).
func ClearRules(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() || !IsRuleFile(p) {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := make([]byte, len(Magic))
		k, _ := io.ReadFull(f, h)
		f.Close()
		if !Is(h[:k]) {
			r, _ := filepath.Rel(dir, p)
			out = append(out, r)
		}
		return nil
	})
	return out, err
}

// EncryptSuffix — кожен файл теки dir (з підтеками) з одним із закінчень suffixes зашифрувати на місці
// (сховище: карантин *.docscan-bak, код макросів *.vba.txt ...); уже зашифровані пропускаються, файл, який
// зараз не прочитати, — теж (наступного разу). Повертає кількість зашифрованих.
func EncryptSuffix(dir string, suffixes ...string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		ok := false
		for _, s := range suffixes {
			ok = ok || strings.HasSuffix(d.Name(), s)
		}
		if !ok {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || Is(b) {
			return nil
		}
		if WriteFile(p, b, 0o600) == nil {
			n++
		}
		return nil
	})
	return n, err
}
