//go:build windows

package safefs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// a folder of the path is a junction (any user can make one): Open and CreateNew refuse, the file behind it stays
func TestJunctionRefused(t *testing.T) {
	dir := t.TempDir()
	prot := filepath.Join(dir, "protected")
	os.MkdirAll(prot, 0o755)
	victim := filepath.Join(prot, "system.dll")
	os.WriteFile(victim, []byte("system"), 0o644)
	j := filepath.Join(dir, "userdir")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, prot).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if _, err := Open(filepath.Join(j, "system.dll"), true); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("open through a junction: %v", err)
	}
	if _, err := CreateNew(filepath.Join(j, "new.dll")); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("create through a junction: %v", err)
	}
	if _, err := os.Stat(filepath.Join(prot, "new.dll")); !os.IsNotExist(err) {
		t.Fatalf("a file was left behind the junction: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "system" {
		t.Fatalf("protected file changed: %q", b)
	}
}
