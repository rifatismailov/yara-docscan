package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exceptions of the organisation (mirror) and of this PC (whitelist.local.json, the web interface) work together;
// the record says where the entry came from; a file without an exception goes on to the scan
func TestExceptions(t *testing.T) {
	dir := t.TempDir()
	desk := filepath.Join(dir, "Desktop")
	os.MkdirAll(desk, 0o755)
	// шлях у JSON: кожен роздільник (/ на Mac, \ на Windows) — як \\ (екранований \)
	d := strings.ReplaceAll(strings.ReplaceAll(desk, `\`, `/`), `/`, `\\`)
	white := filepath.Join(dir, "whitelist.json")
	os.WriteFile(white, []byte(`{"schema":1,"entries":[{"path":"`+d+`\\Accounting.exe","comment":"accounting"}]}`), 0o644)
	lg := &Logger{a: &appender{file: filepath.Join(dir, "watcher.log"), maxBytes: 1 << 20, keep: 1}}
	w := &Watcher{c: &Config{OutDir: dir}, log: lg}
	w.lists = newLists(white, lg)
	acc := filepath.Join(desk, "Accounting.exe")
	app := filepath.Join(desk, "OurApp.exe")
	other := filepath.Join(desk, "game.exe")
	for _, f := range []string{acc, app, other} {
		os.WriteFile(f, []byte("x"), 0o644)
	}
	r := &Record{}
	if !w.applyLists(r, acc, "", &worker{}) || r.List.Source != "mirror" || r.List.Entry != 0 || r.Verdict != "INFO" {
		t.Fatalf("organisation exception: %+v %+v", r, r.List)
	}
	if w.applyLists(&Record{}, app, "", &worker{}) {
		t.Fatal("no local exception yet: must be scanned")
	}

	os.WriteFile(localPath(white), []byte(`{"schema":1,"entries":[{"path":"`+d+`\\OurApp.exe","comment":"own program","by":"admin"}]}`), 0o644)
	w.lists.mu.Lock()
	w.lists.checked = time.Time{} // re-read now (normally every 2 s)
	w.lists.mu.Unlock()
	r = &Record{}
	if !w.applyLists(r, app, "", &worker{}) || r.List.List != "white" || r.List.Source != "local" || r.List.Entry != 0 || r.Verdict != "INFO" {
		t.Fatalf("local exception: %+v %+v", r, r.List)
	}
	r = &Record{}
	if w.applyLists(r, other, "", &worker{}) || r.List != nil || r.Verdict != "" {
		t.Fatalf("no exception: must go to the scan: %+v", r)
	}
	// a broken local file: the previous version stays
	os.WriteFile(localPath(white), []byte(`{"schema":1,"entries":[{"path":"*"`), 0o644)
	w.lists.mu.Lock()
	w.lists.checked = time.Time{}
	w.lists.mu.Unlock()
	if !w.applyLists(&Record{}, app, "", &worker{}) {
		t.Fatal("broken local list: the previous version must stay in force")
	}
}
