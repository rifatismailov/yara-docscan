package dsenc

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSealOpen(t *testing.T) {
	for _, p := range [][]byte{nil, []byte("rule x { condition: true }"), bytes.Repeat([]byte{0, 1, 2}, 100000)} {
		e := Seal(p)
		if !Is(e) || len(e) != len(p)+Overhead || bytes.Contains(e, []byte("condition")) {
			t.Fatalf("sealed: %d bytes", len(e))
		}
		d, err := Open(e)
		if err != nil || !bytes.Equal(d, p) {
			t.Fatalf("open: %v", err)
		}
		e[len(e)-1] ^= 1
		if _, err := Open(e); err == nil {
			t.Fatal("a damaged file opened")
		}
	}
	if b, err := Plain([]byte("plain")); err != nil || string(b) != "plain" {
		t.Fatal("plain passes as is")
	}
}

func TestEncryptRules(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "general"), 0o755)
	os.WriteFile(filepath.Join(dir, "index.yar"), []byte(`include "general/a.yar"`), 0o644)
	os.WriteFile(filepath.Join(dir, "general", "a.yar"), []byte("rule a { condition: true }"), 0o644)
	os.WriteFile(filepath.Join(dir, "general", "b.yara"), []byte("rule b { condition: true }"), 0o644)
	os.WriteFile(filepath.Join(dir, "VERSION.txt"), []byte("v1"), 0o644)
	os.WriteFile(filepath.Join(dir, "LICENSE-x"), []byte("MIT"), 0o644)
	if c, _ := ClearRules(dir); len(c) != 3 {
		t.Fatalf("clear before: %v", c)
	}
	if n, err := EncryptRules(dir); n != 3 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if n, _ := EncryptRules(dir); n != 0 {
		t.Fatal("encrypted twice")
	}
	if c, _ := ClearRules(dir); len(c) != 0 {
		t.Fatalf("clear after: %v", c)
	}
	b, _ := ReadFile(filepath.Join(dir, "general", "a.yar"))
	raw, _ := os.ReadFile(filepath.Join(dir, "general", "a.yar"))
	v, _ := os.ReadFile(filepath.Join(dir, "VERSION.txt"))
	if string(b) != "rule a { condition: true }" || !Is(raw) || string(v) != "v1" {
		t.Fatal("tree")
	}
}
