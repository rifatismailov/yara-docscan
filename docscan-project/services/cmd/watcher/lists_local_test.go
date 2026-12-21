package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exceptions (by sha256 only) of the organisation (mirror) and of this PC (whitelist.local.json, the web interface)
// work together; the record says where the entry came from; a file without an exception goes on to the scan;
// an old entry by path does nothing
func TestExceptions(t *testing.T) {
	dir := t.TempDir()
	acc, app, other := strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)
	white := filepath.Join(dir, "whitelist.json")
	os.WriteFile(white, []byte(`{"schema":1,"entries":[{"sha256":"`+acc+`","comment":"accounting"},`+
		`{"path":"C:\\Users\\*\\Desktop\\game.exe","comment":"old entry by path"}]}`), 0o644)
	lg := &Logger{a: &appender{file: filepath.Join(dir, "watcher.log"), maxBytes: 1 << 20, keep: 1}}
	w := &Watcher{c: &Config{OutDir: dir}, log: lg}
	w.lists = newLists(white, lg)
	r := &Record{}
	if !w.applyLists(r, `C:\Users\anna\Desktop\Accounting.exe`, acc, &worker{}) || r.List.Source != "mirror" || r.List.Entry != 0 ||
		r.List.By != "sha256" || r.Verdict != "INFO" {
		t.Fatalf("organisation exception: %+v %+v", r, r.List)
	}
	if w.applyLists(&Record{}, `C:\Users\anna\Desktop\game.exe`, other, &worker{}) {
		t.Fatal("an old exception by path must not work any more")
	}
	if w.applyLists(&Record{}, `C:\x\OurApp.exe`, app, &worker{}) {
		t.Fatal("no local exception yet: must be scanned")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "watcher.log")); !strings.Contains(string(b), "not supported any more") {
		t.Errorf("the ignored old entry is not in watcher.log:\n%s", b)
	}

	os.WriteFile(localPath(white), []byte(`{"schema":1,"entries":[{"sha256":"`+app+`","comment":"own program","by":"admin"}]}`), 0o644)
	w.lists.mu.Lock()
	w.lists.checked = time.Time{} // re-read now (normally every 2 s)
	w.lists.mu.Unlock()
	r = &Record{}
	if !w.applyLists(r, `C:\x\OurApp.exe`, app, &worker{}) || r.List.List != "white" || r.List.Source != "local" || r.List.Entry != 0 || r.Verdict != "INFO" {
		t.Fatalf("local exception: %+v %+v", r, r.List)
	}
	r = &Record{}
	if w.applyLists(r, `C:\x\game.exe`, other, &worker{}) || r.List != nil || r.Verdict != "" {
		t.Fatalf("no exception: must go to the scan: %+v", r)
	}
	// a broken local file: the previous version stays
	os.WriteFile(localPath(white), []byte(`{"schema":1,"entries":[{"sha256":"`), 0o644)
	w.lists.mu.Lock()
	w.lists.checked = time.Time{}
	w.lists.mu.Unlock()
	if !w.applyLists(&Record{}, `C:\x\OurApp.exe`, app, &worker{}) {
		t.Fatal("broken local list: the previous version must stay in force")
	}
}
