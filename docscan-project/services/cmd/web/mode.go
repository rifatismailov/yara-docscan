package main

// Сторінка «Режим»: повний / detect only (settings.json). Watcher застосовує
// зміни сам, за 5 с, без перезапуску; install.json синхронізується, щоб install.ps1 -Reuse не повернув старий режим.
// Теки під наглядом і кількість сканувань у вебі не змінюються — їх задає інсталятор (-WatchPath, -Workers).
// Опис: docscan-project/DOCSCAN.md#web.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// settings.json — той самий формат, що services/cmd/watcher/settings.go

type wSettings struct {
	DetectOnly           *bool    `json:"detect_only,omitempty"`
	WatchPath            []string `json:"watch_path,omitempty"`
	Workers              *int     `json:"workers,omitempty"`
	BlacklistPausedUntil string   `json:"blacklist_paused_until,omitempty"` // від чорного списку (прибраний): лише щоб старий файл читався
	BlacklistPausedBy    string   `json:"blacklist_paused_by,omitempty"`
	USBScan              string   `json:"usb_scan,omitempty"` // off | detect | full; "" — як режим (scan.go)
}

func readSettings(p paths) (wSettings, error) {
	var s wSettings
	b, err := os.ReadFile(p.settingsFile())
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	d := json.NewDecoder(bytes.NewReader(noBOM(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, fmt.Errorf("%s: %w", p.settingsFile(), err)
	}
	return s, nil
}

func writeSettings(p paths, s wSettings) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	err := writeFileAtomic(p.settingsFile(), append(b, '\n'), 0o644)
	markWeb(p.settingsFile())
	return err
}

// effectiveDetectOnly — режим, у якому зараз працює watcher: settings.json, інакше параметр служби / install.json.
func (s *server) effectiveDetectOnly(set wSettings) (bool, string) {
	if set.DetectOnly != nil {
		return *set.DetectOnly, "settings.json"
	}
	if cmd := serviceCommand("DocScanWatcher"); cmd != "" {
		return strings.Contains(strings.ToLower(cmd), "-nodisarm"), "service DocScanWatcher"
	}
	if ip := install(s.p); ip != nil {
		return ip.Params.DetectOnly, "install.json"
	}
	return false, "default"
}

// syncInstallJSON — той самий режим у install.json (params.DetectOnly), щоб install.ps1 -Reuse його зберіг.
func syncInstallJSON(p paths, detect bool) error {
	f := p.installJSON()
	b, err := os.ReadFile(f)
	if err != nil {
		return nil // DocScan поставлено не цим інсталятором — нічого синхронізувати
	}
	var m map[string]any
	if err := json.Unmarshal(noBOM(b), &m); err != nil {
		return fmt.Errorf("install.json: %w", err)
	}
	par, _ := m["params"].(map[string]any)
	if par == nil {
		par = map[string]any{}
	}
	par["DetectOnly"] = detect
	m["params"] = par
	out, _ := json.MarshalIndent(m, "", "    ")
	return writeFileAtomic(f, out, 0o644)
}

// ---------------------------------------------------------------- сторінка

type modeData struct {
	DetectOnly bool
	Source     string
}

func (s *server) mode(q *req) {
	set, err := readSettings(s.p)
	if err != nil {
		s.render(q, "mode", "Режим", err)
		return
	}
	var d modeData
	d.DetectOnly, d.Source = s.effectiveDetectOnly(set)
	if q.r.Method != "POST" {
		s.render(q, "mode", "Режим", d)
		return
	}
	m := q.r.PostFormValue("mode")
	if m != "detect" && m != "full" {
		s.back(q, "/mode", "невідомий режим")
		return
	}
	detect := m == "detect"
	if detect == d.DetectOnly && set.DetectOnly != nil {
		s.back(q, "/mode", "режим не змінився")
		return
	}
	was := "mode " + modeName(d.DetectOnly)
	set.DetectOnly = &detect
	if err := writeSettings(s.p, set); err != nil {
		s.render(q, "mode", "Режим", err)
		return
	}
	if err := syncInstallJSON(s.p, detect); err != nil {
		s.log.Log("ERROR", "%v", err)
	}
	s.audit(q.r, q.user(), "watcher-settings", was+" -> mode "+modeName(detect))
	s.back(q, "/mode", "збережено: режим діє за кілька секунд")
}

func modeName(detect bool) string {
	if detect {
		return "detect-only"
	}
	return "full"
}
