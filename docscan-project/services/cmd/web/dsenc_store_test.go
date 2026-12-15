package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"docscan/services/pkg/dsenc"
)

// A quarantine backup is stored encrypted: restoring it gives the original bytes, its sha256 is that of the original;
// an old backup in clear still works.
func TestEncryptedBackupRestore(t *testing.T) {
	dir := t.TempDir()
	orig := []byte("PK\x03\x04 original document with a macro")
	for _, sealed := range []bool{true, false} {
		bak := filepath.Join(dir, "a.docx.docscan-bak")
		data := orig
		if sealed {
			data = dsenc.Seal(orig)
		}
		if err := os.WriteFile(bak, data, 0o600); err != nil {
			t.Fatal(err)
		}
		want, _ := fileSHA(writeTmp(t, dir, orig))
		if got, err := bakSHA(bak); err != nil || got != want {
			t.Fatalf("sealed=%v: bakSHA %q %v, want %q", sealed, got, err, want)
		}
		dst := filepath.Join(dir, "restored.docx")
		os.Remove(dst)
		if err := copyFile(bak, dst); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(dst); !bytes.Equal(b, orig) {
			t.Fatalf("sealed=%v: restored file differs from the original", sealed)
		}
	}
	// a damaged backup is refused, nothing is written
	bad := dsenc.Seal(orig)
	bad[len(bad)-1] ^= 1
	bak := filepath.Join(dir, "bad.docscan-bak")
	os.WriteFile(bak, bad, 0o600)
	dst := filepath.Join(dir, "bad.docx")
	if err := copyFile(bak, dst); err == nil {
		t.Fatal("a damaged backup was restored")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("a damaged backup left a file")
	}
}

func writeTmp(t *testing.T, dir string, b []byte) string {
	p := filepath.Join(dir, "plain.bin")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
