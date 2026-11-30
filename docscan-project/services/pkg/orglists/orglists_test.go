package orglists

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	ok := "\ufeff" + `{"schema": 1, "serial": 7, "description": "x", "entries": [
	  {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "//fileserver/BIN", "comment": "App", "added": "2026-11-21", "by": "admin"},
	  {"sha256": "` + strings.Repeat("AB", 32) + `", "comment": "own app"}]}`
	l, err := Parse([]byte(ok), "white")
	if err != nil {
		t.Fatal(err)
	}
	if l.Entries[0].LnkTarget != `\\fileserver\bin\` || l.Entries[1].SHA256 != strings.Repeat("ab", 32) || l.Serial != 7 {
		t.Fatalf("not normalised: %+v", l)
	}
	bad := map[string][2]string{
		"schema":             {"white", `{"schema": 2, "entries": []}`},
		"unknown field":      {"white", `{"schema": 1, "entries": [{"path": "C:\\a\\b.exe", "action": "x"}]}`},
		"top field":          {"black", `{"schema": 1, "entry": []}`},
		"empty entry":        {"black", `{"schema": 1, "entries": [{"comment": "x"}]}`},
		"bad sha":            {"black", `{"schema": 1, "entries": [{"sha256": "1234"}]}`},
		"relative path":      {"black", `{"schema": 1, "entries": [{"path": "Downloads\\*.exe"}]}`},
		"env variable path":  {"black", `{"schema": 1, "entries": [{"path": "%USERPROFILE%\\Downloads\\*.exe"}]}`},
		"dotdot path":        {"black", `{"schema": 1, "entries": [{"path": "C:\\Users\\..\\x.exe"}]}`},
		"white all files":    {"white", `{"schema": 1, "entries": [{"path": "C:\\Users\\*\\Downloads\\*.*"}]}`},
		"white whole server": {"white", `{"schema": 1, "entries": [{"lnk_target": "\\\\srv"}]}`},
		"local lnk_target":   {"black", `{"schema": 1, "entries": [{"lnk_target": "C:\\Windows"}]}`},
		"mask in target":     {"black", `{"schema": 1, "entries": [{"lnk_target": "\\\\srv\\*"}]}`},
		"negative serial":    {"black", `{"schema": 1, "serial": -1, "entries": []}`},
		"trailing data":      {"black", `{"schema": 1, "entries": []} {}`},
	}
	for name, c := range bad {
		if _, err := Parse([]byte(c[1]), c[0]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a macOS / Linux absolute path (tests, CLI) is a full path too; a UNC path is not a local file path
	if _, err := Parse([]byte(`{"schema": 1, "entries": [{"path": "/tmp/in/App*.lnk"}]}`), "white"); err != nil {
		t.Errorf("unix absolute path: %v", err)
	}
	if _, err := Parse([]byte(`{"schema": 1, "entries": [{"path": "\\\\srv\\x\\a.exe"}]}`), "black"); err == nil {
		t.Errorf("UNC path accepted as a file path")
	}
	// black list: a whole server and "all .exe of a folder" are fine there
	if _, err := Parse([]byte(`{"schema": 1, "entries": [{"lnk_target": "\\\\evil-srv\\"}, {"path": "C:\\Users\\*\\Downloads\\*.exe"}]}`), "black"); err != nil {
		t.Errorf("black list: %v", err)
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
		{`\\evil-srv\`, `\\evil-srv\share\x.exe`, true},
	} {
		if got := MatchTarget(c.pre, c.t); got != c.want {
			t.Errorf("MatchTarget(%q, %q) = %v", c.pre, c.t, got)
		}
	}
}

func TestDecide(t *testing.T) {
	own := strings.Repeat("a", 64)
	bad := strings.Repeat("b", 64)
	white, err := Parse([]byte(`{"schema": 1, "entries": [
	  {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "\\\\fileserver\\BIN\\"},
	  {"sha256": "`+own+`"},
	  {"sha256": "`+bad+`", "comment": "a mistake: also in the black list"}]}`), "white")
	if err != nil {
		t.Fatal(err)
	}
	black, err := Parse([]byte(`{"schema": 1, "entries": [
	  {"path": "C:\\Users\\*\\Downloads\\*.exe"},
	  {"sha256": "`+bad+`"},
	  {"lnk_target": "\\\\evil-srv\\"}]}`), "black")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	lnk := func(p, target string) File {
		return File{Path: p, SHA256: "c", Target: func() string { calls++; return target }}
	}
	cases := []struct {
		name string
		f    File
		want string
	}{
		{"App shortcut to the share", lnk(`C:\Users\anna\Desktop\App - fileserver.lnk`, `\\fileserver\BIN\App\Bin\App.exe`), "allow:white"},
		{"App-named shortcut to another server", lnk(`C:\Users\anna\Desktop\App.lnk`, `\\evil\x\App.exe`), ""},
		{"any shortcut to the forbidden server", lnk(`C:\Users\anna\Documents\Report.lnk`, `\\evil-srv\share\r.exe`), "block:black"},
		{"exe in Downloads", File{Path: `C:\Users\bob\Downloads\AnyDesk.exe`, SHA256: "c"}, "block:black"},
		{"own app in Downloads (white sha256 beats the folder ban)", File{Path: `C:\Users\bob\Downloads\our.exe`, SHA256: own}, "allow:white"},
		{"known bad file, also in white by mistake", File{Path: `C:\Temp\x.dll`, SHA256: bad}, "block:black"},
		{"ordinary document", File{Path: `C:\Users\bob\Documents\a.docx`, SHA256: "c"}, ""},
	}
	for _, c := range cases {
		d := Decide(white, black, c.f)
		got := ""
		if d.Action != "" {
			got = d.Action + ":" + d.List
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// the target is read only for shortcuts whose other fields matched / that have lnk_target entries
	calls = 0
	Decide(white, black, File{Path: `C:\Users\bob\Documents\a.docx`, SHA256: "c", Target: func() string { calls++; return "" }})
	if calls != 0 {
		t.Errorf("target looked up for a non-shortcut: %d", calls)
	}
	if !NeedsTarget(white) || NeedsTarget(&List{Entries: []Entry{{SHA256: own}}}) {
		t.Errorf("NeedsTarget")
	}
}

func TestCouldContain(t *testing.T) {
	const m = `C:\Users\*\Downloads\**\*.exe`
	for _, c := range []struct {
		pat, dir string
		want     bool
	}{
		{m, `C:\`, true},
		{m, `C:\Users`, true},
		{m, `C:\Users\bob`, true},
		{m, `C:\Users\bob\Downloads`, true},
		{m, `C:\Users\bob\Downloads\x\y`, true},
		{m, `C:\Users\bob\AppData`, false},
		{m, `C:\Users\bob\Documents\Downloads`, false},
		{m, `C:\Windows`, false},
		{`C:\Users\*\Desktop\*.exe`, `C:\Users\bob\Desktop`, true},
		{`C:\Users\*\Desktop\*.exe`, `C:\Users\bob\Desktop\sub`, false}, // * - one folder only
		{`C:\Users\*\Desktop\**pike*.lnk`, `C:\Users\bob\Desktop\sub\x`, true},
		{`C:\Users\*\OneDrive*\Desktop\**\*.exe`, `C:\Users\bob\OneDrive - Org\Desktop`, true},
		{`C:\Users\*\OneDrive*\Desktop\**\*.exe`, `C:\Users\bob\Pictures`, false},
	} {
		if got := CouldContain(c.pat, c.dir); got != c.want {
			t.Errorf("CouldContain(%q, %q) = %v", c.pat, c.dir, got)
		}
	}
}

func TestSweepCandidate(t *testing.T) {
	black := &List{Entries: []Entry{
		{Path: `C:\Users\*\Desktop\**\*.exe`},
		{Path: `C:\Users\*\Downloads\**\*.exe`, SHA256: strings.Repeat("a", 64)},
	}}
	white := &List{Entries: []Entry{
		{Path: `C:\Users\**\pike.exe`},
		{Path: `C:\Users\*\Downloads\**\own.exe`},
		{Path: `C:\Users\*\Desktop\tool.exe`, SHA256: strings.Repeat("b", 64)},
	}}
	for _, c := range []struct {
		p    string
		want bool
	}{
		{`C:\Users\bob\Desktop\x.exe`, true},
		{`C:\Users\bob\Desktop\pike.exe`, false}, // white by path beats black by path
		{`C:\Users\bob\Desktop\tool.exe`, true},  // white needs sha256: Decide checks it with the hash
		{`C:\Users\bob\Downloads\own.exe`, true}, // black sha256 beats white: Decide checks the hash
		{`C:\Users\bob\Documents\x.exe`, false},  // no black mask
		{`C:\Users\bob\Desktop\x.docx`, false},
	} {
		if got := SweepCandidate(white, black, c.p); got != c.want {
			t.Errorf("SweepCandidate(%q) = %v", c.p, got)
		}
	}
	if SweepCandidate(white, nil, `C:\Users\bob\Desktop\x.exe`) {
		t.Error("no black list: candidate")
	}
}

// paths with Cyrillic (UTF-8, two bytes per letter): a mask must match them - before the fix every byte became a
// different character and an exception for "...\МАРКЕТИНГ\...\app.exe" never applied (the black list won)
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
	// the exception (white, path + sha256 as the web writes it) beats the black path mask
	white := &List{Entries: []Entry{{Path: p, SHA256: strings.Repeat("a", 64)}}}
	black := &List{Entries: []Entry{{Path: `C:\Users\*\Desktop\**\*.exe`}}}
	if d := Decide(white, black, File{Path: p, SHA256: strings.Repeat("A", 64)}); d.Action != "allow" {
		t.Fatalf("Cyrillic exception lost to the black list: %+v", d)
	}
	if !CouldContain(`C:\Users\*\Desktop\МАРКЕТИНГ\*.exe`, `C:\Users\a.aleksaev\Desktop\МАРКЕТИНГ`) {
		t.Error("CouldContain with Cyrillic")
	}
}

// a feed of known malware: hundreds of thousands of sha256-only entries next to the organisation's own entries;
// the lookup stays instant and picks the same entry a scan in list order would
func TestBlackSHAIndex(t *testing.T) {
	const n = 300000
	l := &List{Schema: Schema}
	sha := func(i int) string { return fmt.Sprintf("%064x", i) }
	// entry 0: the organisation's own entry with a sha256 AND a path (both must match)
	l.Entries = append(l.Entries, Entry{SHA256: sha(7), Path: `C:\Users\*\Desktop\*.exe`})
	for i := 1; i <= n; i++ {
		l.Entries = append(l.Entries, Entry{SHA256: sha(i)})
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		d := Decide(nil, l, File{Path: `C:\Users\a\Downloads\x.exe`, SHA256: sha(n - i)})
		if d.Action != "block" || d.Index != n-i {
			t.Fatalf("hash %d: got %+v", n-i, d)
		}
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("1000 lookups in a %d-entry list took %s", n, el)
	}
	// the mixed entry comes first in the list: it wins when its path matches too, else the sha-only entry
	if d := Decide(nil, l, File{Path: `C:\Users\a\Desktop\x.exe`, SHA256: strings.ToUpper(sha(7))}); d.Index != 0 {
		t.Fatalf("mixed entry first in the list: got index %d", d.Index)
	}
	if d := Decide(nil, l, File{Path: `C:\Users\a\Downloads\x.exe`, SHA256: sha(7)}); d.Index != 7 {
		t.Fatalf("path not matching the mixed entry: want the sha-only entry 7, got %d", d.Index)
	}
	if d := Decide(nil, l, File{Path: `C:\x.exe`, SHA256: sha(n + 1)}); d.Action != "" {
		t.Fatalf("unknown hash: got %+v", d)
	}
}
