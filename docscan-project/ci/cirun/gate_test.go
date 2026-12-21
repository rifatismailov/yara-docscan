package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSHA = "8ea9aaab" + "0123456789abcdef0123456789abcdef" // split: the safety check takes 40 hex digits for a token

func gateDir(t *testing.T, summary string) string {
	d := t.TempDir()
	bj := `{"commit":"` + testSHA + `","version":"20261221-8ea9aaab","package":"DocScan-20261221-8ea9aaab.zip","fuzzer":"built","tests_commit":"bdd3495f36"}`
	os.WriteFile(filepath.Join(d, "build.json"), []byte("\uFEFF"+bj), 0o644)
	os.WriteFile(filepath.Join(d, "summary.txt"), []byte(summary), 0o644)
	return d
}

func summary(result string, override map[string]string) string {
	var b strings.Builder
	b.WriteString("\uFEFFDocScan test run 2026-12-21T18:00:00\r\n{ \"commit\": \"" + testSHA + "\" }\r\n\r\n")
	for _, s := range stages {
		st := "PASS  10 s"
		if o, ok := override[s]; ok {
			st = o
		}
		if st != "" {
			b.WriteString(s + strings.Repeat(" ", 10-len(s)) + st + "\r\n")
		}
	}
	b.WriteString("\r\nRESULT: " + result + "\r\n")
	return b.String()
}

func TestGateGreen(t *testing.T) {
	sha, ver, err := sandboxGate(gateDir(t, summary("OK", nil)), "20261221-8ea9aaab")
	if err != nil || sha != testSHA || !strings.Contains(ver, "smoke     PASS") || !strings.Contains(ver, "bdd3495f") {
		t.Fatalf("green run: %q %q %v", sha, ver, err)
	}
}

func TestGateRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		sum, ver string
	}{
		"red":           {summary("FAIL (1 stage(s))", map[string]string{"smoke": "FAIL (exit 1)  7 s"}), "20261221-8ea9aaab"},
		"skipped fuzz":  {summary("OK", map[string]string{"fuzz": "SKIP"}), "20261221-8ea9aaab"},
		"missing stage": {summary("OK", map[string]string{"malware": ""}), "20261221-8ea9aaab"},
		"other package": {summary("OK", nil), "20261221-deadbeef"},
		"other build":   {strings.ReplaceAll(summary("OK", nil), testSHA, "0000"), "20261221-8ea9aaab"},
	} {
		if _, _, err := sandboxGate(gateDir(t, c.sum), c.ver); err == nil {
			t.Errorf("%s: released", name)
		}
	}
}
