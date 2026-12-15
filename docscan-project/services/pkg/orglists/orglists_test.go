package orglists

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	ok := "\ufeff" + `{"schema": 1, "serial": 7, "description": "x", "entries": [
	  {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "//fileserver/BIN", "comment": "App", "added": "2026-11-21", "by": "admin"},
	  {"sha256": "` + strings.Repeat("AB", 32) + `", "comment": "own app"}]}`
	l, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if l.Entries[0].LnkTarget != `\\fileserver\bin\` || l.Entries[1].SHA256 != strings.Repeat("ab", 32) || l.Serial != 7 {
		t.Fatalf("not normalised: %+v", l)
	}
	bad := map[string]string{
		"schema":                `{"schema": 2, "entries": []}`,
		"unknown field":         `{"schema": 1, "entries": [{"path": "C:\\a\\b.exe", "action": "x"}]}`,
		"top field":             `{"schema": 1, "entry": []}`,
		"empty entry":           `{"schema": 1, "entries": [{"comment": "x"}]}`,
		"bad sha":               `{"schema": 1, "entries": [{"sha256": "1234"}]}`,
		"relative path":         `{"schema": 1, "entries": [{"path": "Downloads\\*.exe"}]}`,
		"env variable path":     `{"schema": 1, "entries": [{"path": "%USERPROFILE%\\Downloads\\*.exe"}]}`,
		"dotdot path":           `{"schema": 1, "entries": [{"path": "C:\\Users\\..\\x.exe"}]}`,
		"all files of a folder": `{"schema": 1, "entries": [{"path": "C:\\Users\\*\\Downloads\\*.*"}]}`,
		"whole server":          `{"schema": 1, "entries": [{"lnk_target": "\\\\srv"}]}`,
		"local lnk_target":      `{"schema": 1, "entries": [{"lnk_target": "C:\\Windows"}]}`,
		"mask in target":        `{"schema": 1, "entries": [{"lnk_target": "\\\\srv\\*"}]}`,
		"negative serial":       `{"schema": 1, "serial": -1, "entries": []}`,
		"trailing data":         `{"schema": 1, "entries": []} {}`,
	}
	for name, c := range bad {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a macOS / Linux absolute path (tests, CLI) is a full path too; a UNC path is not a local file path
	if _, err := Parse([]byte(`{"schema": 1, "entries": [{"path": "/tmp/in/App*.lnk"}]}`)); err != nil {
		t.Errorf("unix absolute path: %v", err)
	}
	if _, err := Parse([]byte(`{"schema": 1, "entries": [{"path": "\\\\srv\\x\\a.exe"}]}`)); err == nil {
		t.Errorf("UNC path accepted as a file path")
	}
}

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pat, p string
		want   bool
	}{
		{`C:\Users\*\Desktop\App*.lnk`, `C:\Users\anna\Desktop\App - fileserver.lnk`, true},
		{`C:\Users\*\Desktop\App*.lnk`, `c:\users\ANNA\desktop\app.LNK`, true},
		{`C:\Users\*\Desktop\App*.lnk`, `C:\Users\anna\Desktop\sub\App.lnk`, false},
		{`C:\Users\*\Desktop\App*.lnk`, `C:\Users\anna\Documents\App.lnk`, false},
		{`C:\Users\*\Downloads\*.exe`, `C:\Users\bob\Downloads\AnyDesk.exe`, true},
		{`C:\Users\*\Downloads\*.exe`, `C:\Users\bob\Downloads\x\AnyDesk.exe`, false},
		{`C:\Users\*\Downloads\**\*.exe`, `C:\Users\bob\Downloads\x\y\AnyDesk.exe`, true},
		{`C:\Users\*\Downloads\**\*.exe`, `C:\Users\bob\Downloads\AnyDesk.exe`, true}, // "**\" = zero or more folders
		{`C:\Users\*\Downloads\**\AnyDesk*.exe`, `C:\Users\bob\Downloads\AnyDesk.exe`, true},
		{`C:\Users\*\Downloads\**\*.exe`, `C:\Users\bob\Downloads.exe`, false},
		{`C:\Users\*\Downloads\**\*.exe`, `C:\Users\bob\Downloads2\a.exe`, false},
		{`C:\Users\**\pike.exe`, `C:\Users\bob\AppData\pike.exe`, true},
		{`C:\Users\**\pike.exe`, `C:\Users\bob\notpike.exe`, false},
		{`C:\Users\*\Desktop\**pike*.lnk`, `C:\Users\bob\Desktop\a\pike - fs01.lnk`, true},
		{`C:\Users\*\Downloads\setup?.msi`, `C:\Users\bob\Downloads\setup1.msi`, true},
		{`C:\Users\*\Downloads\setup?.msi`, `C:\Users\bob\Downloads\setup12.msi`, false},
		{`C:\Users\*\Downloads\a+b(1).exe`, `C:\Users\bob\Downloads\a+b(1).exe`, true},
	}
	for _, c := range cases {
		if got := MatchPath(c.pat, c.p); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v", c.pat, c.p, got)
		}
	}
}

func TestMatchTarget(t *testing.T) {
	for _, c := range []struct {
		pre, t string
		want   bool
	}{
		{`\\fileserver\bin\`, `\\fileserver\BIN\App\Bin\App.exe`, true},
		{`\\fileserver\bin\`, `\\FILESERVER\bin\x.exe`, true},
		{`\\fileserver\bin\`, `\\fileserver\binx\x.exe`, false},
		{`\\fileserver\bin\`, `\\fileserver\bin\..\other\x.exe`, false},
		{`\\fileserver\bin\`, `C:\Windows\cmd.exe`, false},
		{`\\fileserver\bin\`, ``, false},
	} {
		if got := MatchTarget(c.pre, c.t); got != c.want {
			t.Errorf("MatchTarget(%q, %q) = %v", c.pre, c.t, got)
		}
	}
}

func TestAllow(t *testing.T) {
	own := strings.Repeat("a", 64)
	l, err := Parse([]byte(`{"schema": 1, "entries": [
	  {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "\\\\fileserver\\BIN\\"},
	  {"sha256": "` + own + `"},
	  {"path": "C:\\Users\\*\\Downloads\\**\\setup.exe"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	lnk := func(p, target string) File {
		return File{Path: p, SHA256: "c", Target: func() string { calls++; return target }}
	}
	cases := []struct {
		name   string
		f      File
		want   int
		target string
	}{
		{"App shortcut to the share", lnk(`C:\Users\anna\Desktop\App - fileserver.lnk`, `\\fileserver\BIN\App\Bin\App.exe`), 0, `\\fileserver\BIN\App\Bin\App.exe`},
		{"App-named shortcut to another server", lnk(`C:\Users\anna\Desktop\App.lnk`, `\\evil\x\App.exe`), -1, ""},
		{"own app anywhere (sha256)", File{Path: `C:\Temp\our.exe`, SHA256: strings.ToUpper(own)}, 1, ""},
		{"setup in a Downloads subfolder", File{Path: `C:\Users\bob\Downloads\x\setup.exe`, SHA256: "c"}, 2, ""},
		{"ordinary document", File{Path: `C:\Users\bob\Documents\a.docx`, SHA256: "c"}, -1, ""},
	}
	for _, c := range cases {
		i, tg := Allow(l, c.f)
		if i != c.want || tg != c.target {
			t.Errorf("%s: got (%d, %q), want (%d, %q)", c.name, i, tg, c.want, c.target)
		}
	}
	// the shortcut target is read only for shortcuts whose other fields matched
	calls = 0
	Allow(l, File{Path: `C:\Users\bob\Documents\a.docx`, SHA256: "c", Target: func() string { calls++; return "" }})
	if calls != 0 {
		t.Errorf("target looked up for a non-shortcut: %d", calls)
	}
	if i, _ := Allow(nil, File{Path: `C:\x.exe`}); i != -1 {
		t.Error("no list: allowed")
	}
	if !NeedsTarget(l) || NeedsTarget(&List{Entries: []Entry{{SHA256: own}}}) || NeedsTarget(nil) {
		t.Errorf("NeedsTarget")
	}
}

// paths with Cyrillic (UTF-8, two bytes per letter): a mask must match them - before the fix every byte became a
// different character and an exception for "...\МАРКЕТИНГ\...\app.exe" never applied
func TestCyrillicPaths(t *testing.T) {
	p := `C:\Users\a.aleksaev\Desktop\FS02\МАРКЕТИНГ\Приложение АП\BoosterApp\BoosterApp.exe`
	for pat, want := range map[string]bool{
		p: true,
		`c:\users\a.aleksaev\desktop\fs02\маркетинг\приложение ап\boosterapp\boosterapp.exe`: true, // case-insensitive, Cyrillic too
		`C:\Users\*\Desktop\**\МАРКЕТИНГ\**\*.exe`:                                           true,
		`C:\Users\*\Desktop\FS02\Марке?инг\**\*.exe`:                                         true, // ? is one letter, not one byte
		`C:\Users\*\Desktop\**\БУХГАЛТЕРІЯ\**\*.exe`:                                         false,
		`C:\Users\*\Робочий стіл\*.exe`:                                                      false,
	} {
		if MatchPath(pat, p) != want {
			t.Errorf("MatchPath(%q) != %v", pat, want)
		}
	}
	// the exception as the web writes it (path + sha256)
	l := &List{Entries: []Entry{{Path: p, SHA256: strings.Repeat("a", 64)}}}
	if i, _ := Allow(l, File{Path: p, SHA256: strings.Repeat("A", 64)}); i != 0 {
		t.Fatal("Cyrillic exception not applied")
	}
}
