package main

import (
	"os"
	"path/filepath"
	"testing"

	"docscan/services/pkg/dsenc"
)

func TestEncryptOld(t *testing.T) {
	inst, data := t.TempDir(), t.TempDir()
	files := map[string]string{
		filepath.Join(inst, "rules", "docscan-index.yar"):                      `include "general/a.yar"`,
		filepath.Join(inst, "rules", "general", "a.yara"):                      "rule a { condition: true }",
		filepath.Join(inst, "rules", "LICENSE-x"):                              "MIT",
		filepath.Join(inst, "rules.prev", "docscan-index.yar"):                 "rule p { condition: true }",
		filepath.Join(data, "update", "rules-packages", "v1.0.0", "file.rule"): "rule f { condition: true }",
		filepath.Join(data, "quarantine", "legacy", "evil.exe.0.docscan-bak"):  "MZ evil",
		filepath.Join(data, "macros", "ab.vba.txt"):                            "Sub AutoOpen()",
		filepath.Join(data, "macros", "sent.txt"):                              "ab",
		filepath.Join(data, "results", "rules.yarc"):                           "YARA compiled",
	}
	for p, c := range files {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(c), 0o644)
	}
	if rc := encryptOldCmd([]string{"-EncryptOld", "-InstallDir", inst, "-DataDir", data}); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	for p, c := range files {
		raw, err := os.ReadFile(p)
		base := filepath.Base(p)
		switch base {
		case "LICENSE-x", "sent.txt":
			if string(raw) != c {
				t.Errorf("%s changed", base)
			}
		case "rules.yarc":
			if err == nil {
				t.Error("old rules.yarc in clear not removed")
			}
		default:
			if !dsenc.Is(raw) {
				t.Errorf("%s not encrypted", p)
			}
			if b, _ := dsenc.Plain(raw); string(b) != c {
				t.Errorf("%s: content changed", base)
			}
		}
	}
	// twice: nothing more to do
	if rc := encryptOldCmd([]string{"-EncryptOld", "-InstallDir", inst, "-DataDir", data}); rc != 0 {
		t.Fatal("second run")
	}
}
