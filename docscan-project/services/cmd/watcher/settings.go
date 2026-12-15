package main

// Опис: docscan-project/DOCSCAN.md#architecture — settings.json: режим, флешки, теки.

// settings.json (<DataDir>\settings.json, -Settings): налаштування поверх параметрів служби. Пишуть веб-інтерфейс
// (docscan-web.exe) і install.ps1. Перечитується, щойно змінився (раз на 5 с):
//
//	detect_only             режим: true — лише повідомлення (як -NoDisarm), false — знешкодження і карантин; одразу
//	usb_scan                новий знімний носій (флешка, USB-диск, SD): off — не сканувати, detect — лише повідомлення,
//	                        full — як увесь DocScan (знешкодження і карантин); без поля — як режим (scanjob.go); одразу
//	watch_path, workers     теки і кількість сканувань — під час старту служби (веб перезапускає службу)
//
// blacklist_paused_until / blacklist_paused_by — від чорного списку (прибраний у v1.0.11): у старих файлах
// приймаються й ігноруються. Зламаний файл не застосовується: лишаються попередні значення, у watcher.log — ERROR.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Settings — settings.json.
type Settings struct {
	DetectOnly           *bool    `json:"detect_only,omitempty"`
	WatchPath            []string `json:"watch_path,omitempty"`
	Workers              *int     `json:"workers,omitempty"`                // 0 — автоматично
	BlacklistPausedUntil string   `json:"blacklist_paused_until,omitempty"` // застаріле, ігнорується
	BlacklistPausedBy    string   `json:"blacklist_paused_by,omitempty"`    // застаріле, ігнорується
	USBScan              string   `json:"usb_scan,omitempty"`               // off | detect | full; "" — як режим
}

func parseSettings(b []byte) (*Settings, error) {
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	d.DisallowUnknownFields()
	var s Settings
	if err := d.Decode(&s); err != nil {
		return nil, err
	}
	switch s.USBScan {
	case "", "off", "detect", "full":
	default:
		return nil, fmt.Errorf("usb_scan %q: off, detect or full", s.USBScan)
	}
	if s.Workers != nil && (*s.Workers < 0 || *s.Workers > 64) {
		return nil, fmt.Errorf("workers %d: 0 (automatic) .. 64", *s.Workers)
	}
	return &s, nil
}

// settingsState — поточні налаштування watcher-а (file — settings.json; "" — немає).
type settingsState struct {
	mu        sync.Mutex
	file      string
	mod       time.Time
	size      int64
	known     bool
	cur       Settings
	flagNoDis bool // -NoDisarm з параметрів служби (коли в settings.json немає detect_only)
}

// noDisarm — зараз лише повідомлення (DetectOnly).
func (w *Watcher) noDisarm() bool {
	if w.set == nil {
		return w.c.NoDisarm
	}
	w.set.mu.Lock()
	defer w.set.mu.Unlock()
	if w.set.cur.DetectOnly != nil {
		return *w.set.cur.DetectOnly
	}
	return w.set.flagNoDis
}

// loadSettings — під час старту: прочитати і застосувати теки / кількість сканувань.
func (w *Watcher) loadSettings() {
	w.set = &settingsState{file: w.c.Settings, flagNoDis: w.c.NoDisarm}
	if w.c.Settings == "" {
		return
	}
	w.reloadSettings(time.Now())
	w.set.mu.Lock()
	s := w.set.cur
	w.set.mu.Unlock()
	if len(s.WatchPath) > 0 {
		w.c.WatchPath = s.WatchPath
	}
	if s.Workers != nil {
		if *s.Workers > 0 {
			w.c.MinWorkers, w.c.MaxWorkers = *s.Workers, *s.Workers
		}
	}
}

// reloadSettings — файл змінився: нові значення (режим, флешки — одразу).
func (w *Watcher) reloadSettings(now time.Time) {
	st := w.set
	if st == nil || st.file == "" {
		return
	}
	st.mu.Lock()
	fi, err := os.Stat(st.file)
	switch {
	case err != nil || !fi.Mode().IsRegular():
		if st.known {
			st.known, st.cur = false, Settings{}
			w.log.Log("INFO", "settings: %s removed - the service parameters apply", st.file)
		}
	case !st.known || !fi.ModTime().Equal(st.mod) || fi.Size() != st.size:
		first := !st.known
		st.known, st.mod, st.size = true, fi.ModTime(), fi.Size()
		b, err := os.ReadFile(st.file)
		var s *Settings
		if err == nil {
			s, err = parseSettings(b)
		}
		if err != nil {
			w.log.Log("ERROR", "settings: %s is broken, the previous values stay: %v", st.file, err)
		} else {
			old := st.cur
			st.cur = *s
			mode := func(x Settings) string {
				if x.DetectOnly == nil {
					return map[bool]string{true: "detect-only (service parameter)", false: "full (service parameter)"}[st.flagNoDis]
				}
				return map[bool]string{true: "detect-only", false: "full"}[*x.DetectOnly]
			}
			if first || mode(old) != mode(*s) {
				w.log.Log("INFO", "settings: mode %s", mode(*s))
			}
			if !first && s.USBScan != old.USBScan {
				w.log.Log("INFO", "settings: automatic scan of removable media %s", map[string]string{"": "as the mode", "off": "off", "detect": "detect-only", "full": "full"}[s.USBScan])
			}
		}
	}
	st.mu.Unlock()
}
