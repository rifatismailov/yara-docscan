package main

import (
	"docscan/services/pkg/rulesource"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// a signed-in session of a Windows account (testAccount) for the page tests; a POST carries the Windows password
// for the dangerous actions (confirm_pw) unless the form sets its own
func signedIn(t *testing.T) (*server, paths, func(method, path string, form url.Values) *httptest.ResponseRecorder) {
	p := testPaths(t)
	os.MkdirAll(filepath.Join(p.data, "update"), 0o755)
	s, err := newServer(p, "127.0.0.1:8741", newLogger(p.webLog()))
	if err != nil {
		t.Fatal(err)
	}
	s.acc, s.owner = fakeAccounts{}, (&fakeOwner{testAccount, true}).get
	tok := s.ss.add(testAccount, "tester", time.Now())
	csrf := s.ss.get(tok, time.Now()).csrf
	return s, p, func(method, path string, form url.Values) *httptest.ResponseRecorder {
		var r *http.Request
		if form != nil {
			form.Set("csrf", csrf)
			if _, own := form[confirmField]; !own {
				form.Set(confirmField, testPassword)
			}
			r = httptest.NewRequest(method, "https://127.0.0.1:8741"+path, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(method, "https://127.0.0.1:8741"+path, nil)
		}
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
}

// fakeLists — не справжній токен списків: перевіряється, що веб ніде його не показує
const fakeLists = "TEST-ONLY-NOT-REAL"

func auditHas(t *testing.T, p paths, action string) string {
	b, _ := os.ReadFile(p.resultsLog())
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"action":"`+action+`"`) {
			return l
		}
	}
	t.Errorf("no audit record %s", action)
	return ""
}

func TestMode(t *testing.T) {
	_, p, do := signedIn(t)
	os.WriteFile(filepath.Join(p.data, "install.json"), []byte(`{"installed":"DocScan v1.0.8","params":{"DetectOnly":false,"WatchPath":["C:\\Users"],"Workers":0,"OssecDir":"x"}}`), 0o644)
	if w := do("GET", "/mode", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `value="detect"`) {
		t.Fatalf("mode page %d", w.Code)
	}
	// the mode page has no folders / parallel scans (the installer sets them) and no black list pause
	if w := do("GET", "/mode", nil).Body.String(); strings.Contains(w, `name="watch"`) || strings.Contains(w, `name="workers"`) || strings.Contains(w, `value="1h"`) {
		t.Fatal("mode page: folders / workers / pause shown")
	}
	// detect-only: only the mode changes; folders and parallel scans set by the installer stay
	os.WriteFile(p.settingsFile(), []byte(`{"watch_path":["C:\\Users","D:\\Share"],"workers":4}`), 0o644)
	// fields the mode form does not have (an old page, a forged form): refused before the handler, nothing changes
	if w := do("POST", "/mode", url.Values{"mode": {"detect"}, "watch": {"Users"}, "workers": {"9"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown fields: %d %s", w.Code, w.Body.String())
	}
	if set, _ := readSettings(p); set.DetectOnly != nil {
		t.Fatal("a refused form changed the mode")
	}
	if w := do("POST", "/mode", url.Values{"mode": {"nonsense"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("unknown mode: %d", w.Code)
	}
	if set, _ := readSettings(p); set.DetectOnly != nil {
		t.Fatal("an unknown mode value changed the mode")
	}
	if w := do("POST", "/mode", url.Values{"mode": {"detect"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("save mode: %d %s", w.Code, w.Body.String())
	}
	set, err := readSettings(p)
	if err != nil || set.DetectOnly == nil || !*set.DetectOnly || len(set.WatchPath) != 2 || set.Workers == nil || *set.Workers != 4 {
		t.Fatalf("settings.json: %+v %v", set, err)
	}
	var ij map[string]map[string]any
	b, _ := os.ReadFile(filepath.Join(p.data, "install.json"))
	json.Unmarshal(b, &ij)
	if ij["params"]["DetectOnly"] != true || ij["params"]["OssecDir"] != "x" || ij["params"]["Workers"] != float64(0) {
		t.Fatalf("install.json not synced (or other params lost): %v", ij["params"])
	}
	auditHas(t, p, "watcher-settings")
	// the old black list pause fields in settings.json: still readable, the page has no pause any more
	os.WriteFile(p.settingsFile(), []byte(`{"detect_only":true,"blacklist_paused_until":"manual","blacklist_paused_by":"admin"}`), 0o644)
	if _, err := readSettings(p); err != nil {
		t.Fatalf("old settings.json: %v", err)
	}
	if w := do("GET", "/", nil); w.Code != 200 || strings.Contains(w.Body.String(), "на паузі") {
		t.Fatal("status page: a pause banner")
	}
}

func TestUpdates(t *testing.T) {
	s, p, do := signedIn(t)
	key := "ed25519:2vfxMxxGiMm8CVAnXqC173tSP3FKFOS2tMIn8YBTM5k="
	os.WriteFile(p.updaterJSON(), []byte(`{"mode":"github","check_every_hours":6,"github":{"repo":"rifatismailov/yara-docscan"},"marker":{"file":"C:\\x\\update.json"},"lists":{"url":"","token":`+strconv.Quote(fakeLists)+`}}`), 0o600)
	var checked string
	s.checkCfg = func(f string) error {
		b, _ := os.ReadFile(f)
		checked = string(b)
		if strings.Contains(checked, `"mode": "sometimes"`) {
			return errors.New(`mode "sometimes" (github | mirror | marker | off)`)
		}
		return nil
	}
	page := do("GET", "/updates", nil).Body.String()
	if strings.Contains(page, fakeLists) {
		t.Fatal("the token must never reach the page")
	}
	// updater.json without "rules": the pages show the default rules source, the same the updater uses
	if !strings.Contains(page, rulesource.DefaultMirror) || !strings.Contains(page, "за замовчуванням") {
		t.Fatal("/updates must show the default rules source (Anthophila_Pollen full)")
	}
	if st := do("GET", "/", nil).Body.String(); !strings.Contains(st, rulesource.DefaultMirror) || !strings.Contains(st, "за замовчуванням") {
		t.Fatal("the status page must show the default rules source (Anthophila_Pollen full)")
	}
	form := url.Values{"mode": {"mirror"}, "mirror": {"https://example.org/docscan"}, "every": {"6"}, "repo": {"rifatismailov/yara-docscan"},
		"rules_mirror": {"https://example.org/rules"}, "extra_keys": {key}, "lists_url": {"https://example.org/lists"}, "lists_keys": {key}, "lists_every": {"24"}}
	if w := do("POST", "/updates", form); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	var c updConfig
	b, _ := os.ReadFile(p.updaterJSON())
	json.Unmarshal(b, &c)
	if c.Mode != "mirror" || c.Rules.Mirror.URL != "https://example.org/rules" || c.Lists.Token != fakeLists || c.Marker.File != `C:\x\update.json` || len(c.ExtraPublicKeys) != 1 {
		t.Fatalf("updater.json: %+v", c)
	}
	if !fileExists(p.updaterJSON() + ".bak") {
		t.Fatal("no updater.json.bak")
	}
	a := auditHas(t, p, "updater-config")
	if !strings.Contains(a, "mode:") || strings.Contains(a, fakeLists) {
		t.Fatalf("audit: %s", a)
	}
	// refused by the updater -> nothing written, the form keeps what was typed
	form.Set("mode", "sometimes")
	w := do("POST", "/updates", form)
	if !strings.Contains(w.Body.String(), "відхиляє") || !strings.Contains(w.Body.String(), "https://example.org/rules") {
		t.Fatalf("refused config: %s", w.Body.String())
	}
	b2, _ := os.ReadFile(p.updaterJSON())
	if string(b2) != string(b) {
		t.Fatal("a refused config was written")
	}
	// token: cleared only on purpose
	form.Set("mode", "mirror")
	form.Set("lists_token_clear", "on")
	do("POST", "/updates", form)
	b, _ = os.ReadFile(p.updaterJSON())
	if strings.Contains(string(b), fakeLists) {
		t.Fatal("token not cleared")
	}
	// check now
	if w := do("POST", "/updates/check", url.Values{}); w.Code != http.StatusSeeOther || !fileExists(filepath.Join(p.data, "update", "check-now")) {
		t.Fatalf("check now: %d", w.Code)
	}
	auditHas(t, p, "update-check-now")
	if l, _ := os.ReadFile(p.webLog()); regexp.MustCompile(`template`).Match(l) {
		t.Fatalf("template error: %s", l)
	}
}
