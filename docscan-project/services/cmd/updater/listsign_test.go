package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"docscan/services/pkg/manifest"
	"docscan/services/pkg/orglists"
)

func TestSignList(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "org-lists.key")
	if newListKeyCmd([]string{"-NewListKey", "-Out", key}) != 0 {
		t.Fatal("NewListKey failed")
	}
	if newListKeyCmd([]string{"-NewListKey", "-Out", key}) == 0 {
		t.Fatal("NewListKey overwrote an existing key")
	}
	// права 0600 — лише Unix; на Windows біти режиму нічого не значать (доступ — ACL теки)
	if st, _ := os.Stat(key); runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		t.Errorf("key file readable by others: %v", st.Mode())
	}
	seedB, _ := os.ReadFile(key)
	pub, err := manifest.PublicKeyOf(strings.TrimSpace(string(seedB)))
	if err != nil {
		t.Fatal(err)
	}
	bl := filepath.Join(dir, "whitelist.json")
	os.WriteFile(bl, []byte(`{"schema": 1, "entries": [{"sha256": "`+strings.Repeat("a", 64)+`"}, {"sha256": "`+strings.Repeat("b", 64)+`", "comment": "acc.exe"}]}`), 0o644)
	if signListCmd([]string{"-SignList", bl, "-Key", key}) != 0 {
		t.Fatal("SignList failed")
	}
	verify := func() *orglists.List {
		t.Helper()
		data, _ := os.ReadFile(bl)
		sig, _ := os.ReadFile(bl + ".sig")
		if _, err := manifest.VerifySig(data, string(sig), []string{pub}); err != nil {
			t.Fatalf("signature does not verify: %v", err)
		}
		l, err := orglists.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l1 := verify()
	if l1.Serial < 20260101000000 || len(l1.Entries) != 2 {
		t.Fatalf("serial / content: %+v", l1)
	}
	// re-sign: serial grows even within the same second
	if signListCmd([]string{"-SignList", bl, "-Kind", "white", "-Key", key}) != 0 {
		t.Fatal("second SignList (old -Kind white) failed")
	}
	if l2 := verify(); l2.Serial <= l1.Serial {
		t.Fatalf("serial did not grow: %d -> %d", l1.Serial, l2.Serial)
	}
	// the removed black list / an invalid exception / no key: refused, nothing signed
	if signListCmd([]string{"-SignList", bl, "-Kind", "black", "-Key", key}) == 0 {
		t.Error("-Kind black accepted")
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"schema": 1, "entries": [{"path": "C:\\Program Files\\Accounting\\acc.exe"}]}`), 0o644)
	if signListCmd([]string{"-SignList", bad, "-Key", key}) == 0 {
		t.Error("an exception by path signed (exceptions are by sha256 only)")
	}
	t.Setenv("DOCSCAN_LISTS_KEY", "")
	if signListCmd([]string{"-SignList", bl}) == 0 {
		t.Error("signed without a key")
	}
	t.Setenv("DOCSCAN_LISTS_KEY", strings.TrimSpace(string(seedB)))
	if signListCmd([]string{"-SignList", bl}) != 0 {
		t.Error("key from DOCSCAN_LISTS_KEY not used")
	}
	verify()
}
