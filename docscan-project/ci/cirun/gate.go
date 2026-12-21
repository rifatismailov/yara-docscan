package main

// Умова релізу: пакет пройшов повний прогін у Windows Sandbox (github.com/rifatismailov/docscan-test-vectors) зеленим.
// Тека релізу (з тестового ПК) містить:
//
//	DocScan-<дата>-<коміт>.zip   (або dist\DocScan-...zip) — пакет, який тестували (C:\ci\build\dist)
//	build.json                   — що зібрано: commit, version, package, fuzzer (C:\ci\build\build.json)
//	summary.txt                  — результат прогону (C:\ci\out\summary.txt)

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// stages — етапи run-all.ps1, які мають бути PASS (SKIP будь-якого — не повний прогін, релізу немає).
var stages = []string{"fetch", "gotest", "verdicts", "confine", "critical", "hostile", "corpus", "malware", "fuzz", "smoke"}

var stageRe = regexp.MustCompile(`(?m)^(\w+)\s+(PASS|FAIL|SKIP|EXCEPTION)\b.*$`)

type buildInfo struct {
	Commit      string `json:"commit"`
	Version     string `json:"version"`
	Package     string `json:"package"`
	Fuzzer      string `json:"fuzzer"`
	TestsCommit string `json:"tests_commit"`
}

// sandboxGate перевіряє теку dir для пакета версії ver (<дата>-<коміт8>): повертає повний коміт збірки і таблицю
// етапів для опису релізу; помилка — релізу немає.
func sandboxGate(dir, ver string) (sha, verified string, err error) {
	var b buildInfo
	raw, err := os.ReadFile(filepath.Join(dir, "build.json"))
	if err != nil {
		return "", "", fmt.Errorf("no build.json of the test PC (C:\\ci\\build\\build.json) in %s", dir)
	}
	if err := json.Unmarshal(trimBOM(raw), &b); err != nil {
		return "", "", fmt.Errorf("build.json: %v", err)
	}
	if b.Version != ver || len(b.Commit) < 8 || !strings.HasSuffix(ver, "-"+b.Commit[:8]) {
		return "", "", fmt.Errorf("build.json is of another build (version %q, commit %q), the package is %s", b.Version, b.Commit, ver)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "summary.txt"))
	if err != nil {
		return "", "", fmt.Errorf("no summary.txt of the sandbox run (C:\\ci\\out\\summary.txt) in %s", dir)
	}
	sum := strings.ReplaceAll(string(trimBOM(raw)), "\r\n", "\n")
	if !strings.Contains(sum, b.Commit) {
		return "", "", fmt.Errorf("summary.txt is of another build (no commit %s in it)", b.Commit[:8])
	}
	if !regexp.MustCompile(`(?m)^RESULT: OK\s*$`).MatchString(sum) {
		return "", "", fmt.Errorf("the sandbox run is not green (no \"RESULT: OK\" in summary.txt)")
	}
	got := map[string]string{}
	var rows []string
	for _, m := range stageRe.FindAllStringSubmatch(sum, -1) {
		got[m[1]] = m[2]
		rows = append(rows, "    "+strings.TrimSpace(m[0]))
	}
	for _, s := range stages {
		if got[s] != "PASS" {
			st := got[s]
			if st == "" {
				st = "missing"
			}
			return "", "", fmt.Errorf("stage %s: %s - a release needs every stage PASS", s, st)
		}
	}
	tests := b.TestsCommit
	if len(tests) > 8 {
		tests = tests[:8]
	}
	verified = fmt.Sprintf("Windows Sandbox, full run (docscan-test-vectors %s): every stage PASS\n\n%s", tests, strings.Join(rows, "\n"))
	return b.Commit, verified, nil
}

func trimBOM(b []byte) []byte {
	return []byte(strings.TrimPrefix(string(b), "\uFEFF"))
}
