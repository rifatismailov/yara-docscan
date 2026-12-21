package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"docscan/services/pkg/dsenc"
	"docscan/services/pkg/manifest"
)

// noClearRules: ні в rules\, ні в rules-packages\ немає жодного відкритого файлу правил (лише LICENSE / .txt / .md).
func noClearRules(t *testing.T, e *env) {
	t.Helper()
	for _, d := range []string{e.u.rulesDir(), filepath.Join(e.u.work(), "rules-packages")} {
		if left, err := dsenc.ClearRules(d); err != nil || len(left) > 0 {
			t.Fatalf("rules in clear in %s: %v %v", d, left, err)
		}
	}
	if b, _ := dsenc.ReadFile(filepath.Join(e.u.rulesDir(), "general", "a.yar")); !strings.Contains(string(b), "rule a") {
		t.Fatalf("general/a.yar does not decrypt: %q", b)
	}
}

func TestRulesStoredEncrypted(t *testing.T) {
	e, seed, _, srv := rulesEnv(t)
	srv.Config.Handler = serveRules(makeRules(t, seed, "v1.0.1", ""))
	if o := e.u.checkRules(&Request{Component: "rules"}, false, time.Now()); o.Status != "done" {
		t.Fatalf("service update: %+v", o)
	}
	noClearRules(t, e)

	// install.ps1 -Rules <bundle file>
	f := filepath.Join(t.TempDir(), "DocScan-rules-bundle.zip")
	os.WriteFile(f, makeRules(t, seed, "v1.0.2", "").bundle, 0o644)
	if _, err := e.u.installRulesFile(f); err != nil {
		t.Fatal(err)
	}
	noClearRules(t, e)

	// install.ps1 -Rules <URL>: the bundle goes to memory, not to a disk
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(makeRules(t, seed, "v1.0.3", "").bundle) })
	if msg, err := e.u.installRulesFile(srv.URL + "/DocScan-rules-bundle.zip"); err != nil || e.u.installedRules() != "v1.0.3" {
		t.Fatalf("from URL: %q %v", msg, err)
	}
	noClearRules(t, e)

	// install.ps1 without -Rules: from the rules source of the config
	srv.Config.Handler = serveRules(makeRules(t, seed, "v1.0.4", ""))
	e.u.cfg.Rules.Mirror.URL = srv.URL
	if msg, err := e.u.installRulesFile("source"); err != nil || e.u.installedRules() != "v1.0.4" {
		t.Fatalf("from the source: %q %v", msg, err)
	}
	noClearRules(t, e)
}

// без налаштувань правила йдуть з Anthophila_Pollen full у будь-якому режимі; ключ Hive — лише для правил
func TestRulesDefaultSource(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"empty":         `{}`,
		"old installer": `{"mode":"github","rules":{"off":false,"github":{"repo":"rifatismailov/yara-docscan-rules"},"mirror":{"url":""}}}`,
	} {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o644)
		c, err := loadConfig(p, dir)
		if err != nil {
			t.Fatal(err)
		}
		u := &Updater{cfg: c}
		if kind, base := u.rulesBase(&Request{}); kind != "mirror" || base != DefaultRulesMirror {
			t.Errorf("%s: rules from %s %s", name, kind, base)
		}
	}
	p := filepath.Join(dir, "own.json")
	os.WriteFile(p, []byte(`{"rules":{"github":{"repo":"org/own-rules"}}}`), 0o644)
	c, _ := loadConfig(p, dir)
	if kind, _ := (&Updater{cfg: c}).rulesBase(&Request{}); kind != "github" {
		t.Errorf("an explicit rules.github.repo: %s", kind)
	}
	u := &Updater{}
	u.setKeys(&Config{})
	for _, k := range manifest.RulesKeys {
		if contains(u.keys, k) || !contains(u.rulesKeys, k) {
			t.Errorf("key %s: program %v rules %v", k, contains(u.keys, k), contains(u.rulesKeys, k))
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
