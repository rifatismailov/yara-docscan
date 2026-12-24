package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenReadDelete(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.docm")
	os.WriteFile(p, []byte("original"), 0o644)
	f, err := Open(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadAll(); err != nil || string(b) != "original" {
		t.Fatalf("read %q %v", b, err)
	}
	if err := f.Delete(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("not deleted: %v", err)
	}
}

func TestReplaceAndCreate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.docx")
	os.WriteFile(p, []byte("a much longer disarmed copy"), 0o644)
	f, err := Open(p, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Replace([]byte("orig")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if b, _ := os.ReadFile(p); string(b) != "orig" {
		t.Fatalf("replaced: %q", b)
	}
	if _, err := CreateNew(p); err == nil {
		t.Fatal("CreateNew opened an existing file")
	}
	n, err := CreateNew(filepath.Join(dir, "new.txt"))
	if err != nil {
		t.Fatal(err)
	}
	n.Write([]byte("x"))
	n.Close()
}

// a symbolic link (POSIX; on Windows — the Windows run of the test vectors: junction race) and a hard link
// are refused; the target stays untouched
func TestLinksRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "system.dll")
	os.WriteFile(target, []byte("system"), 0o644)
	hard := filepath.Join(dir, "hard.docm")
	if err := os.Link(target, hard); err == nil {
		if _, err := Open(hard, true); !errors.Is(err, ErrUnsafe) {
			t.Errorf("hard link: %v", err)
		}
	}
	if runtime.GOOS != "windows" {
		sym := filepath.Join(dir, "sym.docm")
		os.Symlink(target, sym)
		if _, err := Open(sym, true); err == nil {
			t.Error("symbolic link opened")
		}
		if _, err := CreateNew(sym); err == nil {
			t.Error("CreateNew followed a symbolic link")
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "system" {
		t.Fatalf("target changed: %q", b)
	}
}
