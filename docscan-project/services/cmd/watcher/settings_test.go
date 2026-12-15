package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSettings(t *testing.T) {
	if _, err := parseSettings([]byte(`{"detect_only":true,"watch_path":["C:\\Users"],"workers":4,"usb_scan":"detect"}`)); err != nil {
		t.Fatal(err)
	}
	// the fields of the removed black list pause: an older settings.json is accepted, the values are ignored
	if _, err := parseSettings([]byte(`{"detect_only":false,"blacklist_paused_until":"tomorrow","blacklist_paused_by":"admin"}`)); err != nil {
		t.Fatalf("old pause fields: %v", err)
	}
	for name, b := range map[string]string{
		"unknown field": `{"detect_olny":true}`,
		"usb_scan":      `{"usb_scan":"maybe"}`,
		"workers":       `{"workers":500}`,
		"not json":      `detect_only=1`,
	} {
		if _, err := parseSettings([]byte(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// the mode changes at once; a broken file keeps the previous values
func TestSettingsLive(t *testing.T) {
	dir := t.TempDir()
	set := filepath.Join(dir, "settings.json")
	lg := &Logger{a: &appender{file: filepath.Join(dir, "watcher.log"), maxBytes: 1 << 20, keep: 1}}
	w := &Watcher{c: &Config{Settings: set, OutDir: dir, BackupDir: filepath.Join(dir, "q")}, log: lg}
	w.loadSettings()
	if w.noDisarm() {
		t.Fatal("no settings, no -NoDisarm: full mode")
	}
	os.WriteFile(set, []byte(`{"detect_only":true}`), 0o644)
	w.reloadSettings(time.Now())
	if !w.noDisarm() {
		t.Fatal("detect_only not applied")
	}
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(set, []byte(`{"detect_only":false,"usb_scan":"off"}`), 0o644)
	w.reloadSettings(time.Now())
	if w.noDisarm() {
		t.Fatal("full mode not applied")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "watcher.log"))
	for _, s := range []string{"settings: mode detect-only", "settings: mode full", "removable media off"} {
		if !strings.Contains(string(b), s) {
			t.Errorf("watcher.log: no %q", s)
		}
	}
	// a broken file: the previous values stay
	os.WriteFile(set, []byte(`{"detect_only":`), 0o644)
	w.reloadSettings(time.Now())
	if w.noDisarm() {
		t.Fatal("a broken settings.json changed the mode")
	}
}
