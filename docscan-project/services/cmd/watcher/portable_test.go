//go:build !windows

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"docscan/services/pkg/drives"
	"docscan/services/pkg/osname"
)

func TestPortableMode(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{`E:\DocScan\docscan.exe`, "-ScanDocs"}, true},
		{[]string{"/media/x/DocScan/docscan", "-ScanDocs"}, true},
		{[]string{`C:\Program Files\DocScan\watcher\docscan-watcher.exe`, "-ScanDocs"}, false},
		{[]string{"docscan-watcher.exe", "-Portable", "-ScanDocs"}, true},
	} {
		if got := portableMode(c.args); got != c.want {
			t.Errorf("%v: %v, want %v", c.args, got, c.want)
		}
	}
	if a := portableArgs([]string{"x", "-Portable", "-ScanDocs"}); len(a) != 1 || a[0] != "-ScanDocs" {
		t.Errorf("portableArgs: %v", a)
	}
}

func TestPortableArgs(t *testing.T) {
	var out bytes.Buffer
	for _, bad := range [][]string{{"-Detect"}, {"-ScanDocs", "-ScanPath", "x"}, {"-ScanDocs", "-Detect", "-Disarm"}, {"-Bogus"}} {
		if code := portableMain(bad, &out); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}
	o, err := parsePortable([]string{"-ScanDocs"}, &out)
	if err != nil || !o.detect || o.disarm {
		t.Errorf("no action given must mean -Detect: %+v %v", o, err)
	}
}

// A scan from the "stick": results in <root>\results\<PC>_<time>, report.json / report.txt, the DocScan folder
// itself is not scanned, files are not changed in -Detect.
func TestPortableScan(t *testing.T) {
	top := t.TempDir()
	root := filepath.Join(top, "DocScan")
	os.MkdirAll(filepath.Join(root, "bin"), 0o755)
	os.MkdirAll(filepath.Join(root, "rules"), 0o755)
	os.WriteFile(filepath.Join(root, "bin", osname.Yara()), []byte(fakeYara), 0o755)
	os.WriteFile(filepath.Join(root, "rules", "docscan-index.yar"), []byte("rule x { condition: false }"), 0o644)
	os.WriteFile(filepath.Join(root, "rules", "inside.docx"), []byte("EVIL"), 0o644) // in the DocScan folder: skipped
	docs := filepath.Join(top, "docs")
	os.MkdirAll(docs, 0o755)
	os.WriteFile(filepath.Join(docs, "evil.docx"), []byte("EVIL"), 0o644)
	os.WriteFile(filepath.Join(docs, "clean.docx"), []byte("hello"), 0o644)
	drives.SetFake([]drives.Drive{{Root: "/", Kind: "fixed"}})
	t.Cleanup(func() { drives.SetFake(nil) })

	var out bytes.Buffer
	code := portableMain([]string{"-Root", root, "-ScanPath", top, "-Detect", "-Workers", "2"}, &out)
	if code != 3 {
		t.Fatalf("exit %d, want 3 (threats)\n%s", code, out.String())
	}
	runs, _ := filepath.Glob(filepath.Join(root, "results", "*_*"))
	if len(runs) != 1 {
		t.Fatalf("result folders: %v", runs)
	}
	var rep portableSummary
	b, err := os.ReadFile(filepath.Join(runs[0], "report.json"))
	if err != nil || json.Unmarshal(b, &rep) != nil {
		t.Fatalf("report.json: %v", err)
	}
	if rep.State != "done" || rep.Action != "detect" || rep.Threats != 1 || len(rep.Records) != 1 || rep.Found != 2 {
		t.Fatalf("report: %+v", rep)
	}
	if !strings.Contains(string(rep.Records[0]), "evil.docx") {
		t.Fatalf("record: %s", rep.Records[0])
	}
	txt, _ := os.ReadFile(filepath.Join(runs[0], "report.txt"))
	if !strings.Contains(string(txt), "evil.docx") || !strings.Contains(string(txt), "лише виявлення") {
		t.Fatalf("report.txt:\n%s", txt)
	}
	for _, gone := range []string{"records.jsonl", "rules.yarc", "retry.json"} {
		if exists(filepath.Join(runs[0], gone)) {
			t.Errorf("%s left in the result folder", gone)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(docs, "evil.docx")); string(b) != "EVIL" {
		t.Error("-Detect changed the file")
	}
}
