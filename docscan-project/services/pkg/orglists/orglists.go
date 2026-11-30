// Package orglists — білий і чорний списки організації (whitelist.json / blacklist.json): формат, сувора перевірка
// і зіставлення файлу з записами. Спільний для docscan-watcher (застосовує списки) і docscan-updater (перевіряє й
// ставить списки з дзеркала організації) — щоб обидва вирішували однаково.
//
//	{
//	  "schema": 1,
//	  "serial": 20261121120000,          // номер версії (ставить docscan-updater -SignList; для ручних списків — не обов'язково)
//	  "description": "...",
//	  "entries": [
//	    {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "\\\\fileserver\\BIN\\", "comment": "App"},
//	    {"sha256": "<64 hex>", "comment": "наша внутрішня програма"}
//	  ]
//	}
//
// Поля запису (потрібне хоча б одне; якщо кілька — файл має збігтися з УСІМА):
//
//	path        де лежить файл: повний шлях з маскою; * — будь-що в межах однієї теки, ** — будь-яка глибина
//	            ("**\" — нуль або більше тек: C:\Users\*\Downloads\**\*.exe бере і Downloads\a.exe, і Downloads\x\a.exe),
//	            ? — один символ
//	lnk_target  куди веде ярлик (.lnk): мережева тека \\сервер\шара\ (у чорному списку можна й увесь сервер \\сервер\)
//	sha256      вміст файлу (хеш)
//
// comment / added / by — для людей (навіщо, коли, хто). Регістр літер не важливий.
package orglists

// Опис: docscan-project/DOCSCAN.md#lists — формат і перевірка списків (спільне для всіх служб).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Schema — версія формату.
const Schema = 1

// List — whitelist.json або blacklist.json.
type List struct {
	Schema      int     `json:"schema"`
	Serial      int64   `json:"serial,omitempty"`
	Description string  `json:"description,omitempty"`
	Entries     []Entry `json:"entries"`

	// the sha256 index (built on first use): a feed of known malware adds hundreds of thousands of hash entries,
	// looked up for every file - a scan of them all would slow every check down
	idxOnce  sync.Once
	shaOnly  map[string]int // sha256 -> the first entry that has only this sha256
	shaMixed []int          // entries with a sha256 and a path / lnk_target (all their fields must match), in order
}

func (l *List) shaIndex() {
	l.idxOnce.Do(func() {
		l.shaOnly = make(map[string]int)
		for i := range l.Entries {
			e := &l.Entries[i]
			switch {
			case e.SHA256 == "":
			case e.Path == "" && e.LnkTarget == "":
				if _, ok := l.shaOnly[e.SHA256]; !ok {
					l.shaOnly[e.SHA256] = i
				}
			default:
				l.shaMixed = append(l.shaMixed, i)
			}
		}
	})
}

// blockBySHA — the first black entry (in list order) with a sha256 that the file matches, or -1
func (l *List) blockBySHA(f File, target *string) int {
	l.shaIndex()
	best := -1
	if i, ok := l.shaOnly[strings.ToLower(f.SHA256)]; ok && f.SHA256 != "" {
		best = i
	}
	for _, i := range l.shaMixed {
		if best >= 0 && i > best {
			break
		}
		if l.Entries[i].Match(f, target) {
			return i
		}
	}
	return best
}

// Entry — один запис списку.
type Entry struct {
	Path      string `json:"path,omitempty"`
	LnkTarget string `json:"lnk_target,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Comment   string `json:"comment,omitempty"`
	Added     string `json:"added,omitempty"`
	By        string `json:"by,omitempty"`
}

var (
	shaRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	absRe   = regexp.MustCompile(`^(?:[a-z]:\\|\\[^\\])`) // C:\... або (macOS / Linux, після заміни / на \) \tmp\...
	globMu  sync.Mutex
	globMap = map[string]*regexp.Regexp{}
)

// Parse — суворе читання: невідоме поле, інша схема, неправильний запис — помилка з номером запису.
// kind — "white" або "black" (у білому списку обмеження суворіші: не цілий сервер, не «всі файли теки»).
func Parse(b []byte, kind string) (*List, error) {
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	d.DisallowUnknownFields()
	var l List
	if err := d.Decode(&l); err != nil {
		return nil, fmt.Errorf("not valid JSON of this format: %w", err)
	}
	if d.More() {
		return nil, fmt.Errorf("extra data after the JSON object")
	}
	if l.Schema != Schema {
		return nil, fmt.Errorf(`"schema" must be %d (got %d)`, Schema, l.Schema)
	}
	if l.Serial < 0 {
		return nil, fmt.Errorf(`"serial" must not be negative`)
	}
	for i := range l.Entries {
		if err := checkEntry(&l.Entries[i], kind); err != nil {
			return nil, fmt.Errorf("entries[%d]: %w", i, err)
		}
	}
	return &l, nil
}

func checkEntry(e *Entry, kind string) error {
	if e.Path == "" && e.LnkTarget == "" && e.SHA256 == "" {
		return fmt.Errorf(`give "path", "lnk_target" and/or "sha256"`)
	}
	if e.SHA256 != "" {
		e.SHA256 = strings.ToLower(strings.TrimSpace(e.SHA256))
		if !shaRe.MatchString(e.SHA256) {
			return fmt.Errorf("sha256 %q: expected 64 hex characters (Get-FileHash <file>)", e.SHA256)
		}
	}
	if e.Path != "" {
		p := norm(e.Path)
		if !absRe.MatchString(p) {
			return fmt.Errorf(`path %q: expected a full path like C:\Users\*\Desktop\App*.lnk`, e.Path)
		}
		for _, s := range strings.Split(p, `\`) {
			if s == "." || s == ".." {
				return fmt.Errorf(`path %q: no "." or ".." parts`, e.Path)
			}
		}
		if kind == "white" {
			name := p[strings.LastIndex(p, `\`)+1:]
			if strings.Trim(name, "*?.") == "" {
				return fmt.Errorf("path %q: the white list cannot allow every file of a folder - name the files (App*.lnk, setup.exe)", e.Path)
			}
		}
		e.Path = strings.TrimSpace(e.Path)
	}
	if e.LnkTarget != "" {
		t := norm(e.LnkTarget)
		if !strings.HasPrefix(t, `\\`) {
			return fmt.Errorf(`lnk_target %q: expected a network folder \\server\share\`, e.LnkTarget)
		}
		if strings.ContainsAny(t, `:*?"<>|`) {
			return fmt.Errorf(`lnk_target %q: no : * ? " < > | (no masks here)`, e.LnkTarget)
		}
		parts := strings.Split(strings.TrimSuffix(t[2:], `\`), `\`)
		for _, s := range parts {
			if s == "" || s == "." || s == ".." {
				return fmt.Errorf(`lnk_target %q: empty, "." or ".." part`, e.LnkTarget)
			}
		}
		if kind == "white" && len(parts) < 2 {
			return fmt.Errorf(`lnk_target %q: the white list needs a share (\\server\share\), not a whole server`, e.LnkTarget)
		}
		e.LnkTarget = `\\` + strings.Join(parts, `\`) + `\`
	}
	return nil
}

// norm — для порівняння: "/" -> "\", нижній регістр, без пробілів по краях.
func norm(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "/", `\`))
}

// MatchPath — шлях файлу p підходить під маску pattern (* — у межах теки, ** — будь-яка глибина, ? — один символ).
func MatchPath(pattern, p string) bool {
	return glob(norm(pattern)).MatchString(norm(p))
}

func glob(pat string) *regexp.Regexp {
	globMu.Lock()
	defer globMu.Unlock()
	if re, ok := globMap[pat]; ok {
		return re
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pat); i++ {
		switch c := pat[i]; c {
		case '*':
			if i+2 < len(pat) && pat[i+1] == '*' && pat[i+2] == '\\' {
				b.WriteString(`(?:.*\\)?`) // "**\" — нуль або більше тек: Downloads\**\*.exe бере і Downloads\a.exe
				i += 2
			} else if i+1 < len(pat) && pat[i+1] == '*' {
				b.WriteString(`.*`)
				i++
			} else {
				b.WriteString(`[^\\]*`)
			}
		case '?':
			b.WriteString(`[^\\]`)
		default:
			// pat[i:i+1], НЕ string(c): string(байт) — це руна з таким номером, тож кожен байт кирилиці (UTF-8 —
			// два байти на літеру) ставав іншим символом, і маска з кирилицею не збігалась навіть сама з собою
			// (виключення «...\МАРКЕТИНГ\...\app.exe» не діяло, файл ішов у карантин за чорним списком)
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteString("$")
	re := regexp.MustCompile(b.String())
	globMap[pat] = re
	return re
}

// CouldContain — під текою dir може лежати файл, що підходить під маску pattern. Прохід по наявних файлах (watcher)
// заходить лише в такі теки: для C:\Users\*\Downloads\**\*.exe — лише C:\Users\<профіль>\Downloads, не весь диск.
func CouldContain(pattern, dir string) bool {
	ps := strings.Split(norm(pattern), `\`)
	ds := strings.Split(strings.TrimSuffix(norm(dir), `\`), `\`)
	for i, d := range ds {
		if strings.Contains(ps[i], "**") {
			return true // далі — будь-яка глибина
		}
		if i >= len(ps)-1 {
			return false // остання частина маски — ім'я файлу, а тут ще тека
		}
		if !glob(ps[i]).MatchString(d) {
			return false
		}
	}
	return true
}

// SweepCandidate — файл p, що вже лежить на диску, підпадає під path-запис чорного списку (прохід по наявних
// файлах). Остаточно вирішує Decide (з sha256 і ціллю ярлика); false, якщо білий список дозволяє цей шлях сам по
// собі (запис лише з path), а чорні записи, що збіглися, не мають sha256 (sha256 у чорному сильніший за білий).
func SweepCandidate(white, black *List, p string) bool {
	if black == nil {
		return false
	}
	hit, sha := false, false
	for i := range black.Entries {
		if e := &black.Entries[i]; e.Path != "" && MatchPath(e.Path, p) {
			hit = true
			sha = sha || e.SHA256 != ""
		}
	}
	if !hit {
		return false
	}
	if !sha && white != nil {
		for i := range white.Entries {
			if e := &white.Entries[i]; e.Path != "" && e.SHA256 == "" && e.LnkTarget == "" && MatchPath(e.Path, p) {
				return false
			}
		}
	}
	return true
}

// feedSources — "by" записів, які додає стрічка відомого шкідливого ПЗ (Anthophila_Hive: MalwareBazaar, ThreatFox,
// URLhaus, ClamAV). Таких записів у чорному списку сотні тисяч: веб показує їх підсумком і пошуком, не таблицею.
var feedSources = map[string]bool{"malwarebazaar": true, "threatfox": true, "urlhaus": true, "clamav": true}

// IsFeed — запис додала стрічка: лише sha256 і "by" одного з джерел стрічок.
func IsFeed(e Entry) bool {
	return e.SHA256 != "" && e.Path == "" && e.LnkTarget == "" && feedSources[strings.ToLower(e.By)]
}

// PathMasks — маски path усіх записів списку.
func (l *List) PathMasks() []string {
	if l == nil {
		return nil
	}
	var m []string
	for _, e := range l.Entries {
		if e.Path != "" {
			m = append(m, e.Path)
		}
	}
	return m
}

// MatchTarget — ціль ярлика target лежить у мережевій теці prefix (нормалізований запис lnk_target, з "\" у кінці).
// Ціль з "." / ".." частинами не підходить ні до чого: ними можна вийти з теки.
func MatchTarget(prefix, target string) bool {
	t := norm(target)
	if !strings.HasPrefix(t, `\\`) {
		return false
	}
	for _, s := range strings.Split(t[2:], `\`) {
		if s == "." || s == ".." {
			return false
		}
	}
	return strings.HasPrefix(t, norm(prefix))
}

// File — файл, який перевіряється: шлях, хеш і (лише для ярликів, за потреби) його ціль.
type File struct {
	Path   string
	SHA256 string
	Target func() string // ціль ярлика; викликається лише коли запис має lnk_target (нею треба просканувати ярлик)
}

// IsLnk — файл — ярлик.
func (f File) IsLnk() bool { return strings.HasSuffix(strings.ToLower(f.Path), ".lnk") }

// Match — файл збігається з УСІМА полями запису.
func (e *Entry) Match(f File, target *string) bool {
	if e.SHA256 != "" && !strings.EqualFold(e.SHA256, f.SHA256) {
		return false
	}
	if e.Path != "" && !MatchPath(e.Path, f.Path) {
		return false
	}
	if e.LnkTarget != "" {
		if !f.IsLnk() || f.Target == nil {
			return false
		}
		if *target == "\x00" { // ще не дізнавались
			*target = f.Target()
		}
		if !MatchTarget(e.LnkTarget, *target) {
			return false
		}
	}
	return true
}

// Decision — що робити з файлом за списками.
type Decision struct {
	Action string // "block" | "allow" | "" (списки до файлу не стосуються — звичайне сканування)
	List   string // "black" | "white"
	Index  int    // номер запису
	Entry  Entry
	Target string // ціль ярлика, якщо її дізнавались
}

// Decide — порядок: 1) чорний за sha256 (відомий шкідливий файл — завжди); 2) білий (файл без сканування);
// 3) чорний за шляхом / ціллю ярлика; 4) нічого. Так своя програма з sha256 у білому проходить навіть з теки, де
// *.exe заборонені, а відомий шкідливий файл — ніколи.
func Decide(white, black *List, f File) Decision {
	target := "\x00"
	res := func(a, l string, i int, e Entry) Decision {
		d := Decision{Action: a, List: l, Index: i, Entry: e}
		if target != "\x00" {
			d.Target = target
		}
		return d
	}
	if black != nil {
		if i := black.blockBySHA(f, &target); i >= 0 {
			return res("block", "black", i, black.Entries[i])
		}
	}
	if white != nil {
		for i := range white.Entries {
			if e := &white.Entries[i]; e.Match(f, &target) {
				return res("allow", "white", i, *e)
			}
		}
	}
	if black != nil {
		for i := range black.Entries {
			if e := &black.Entries[i]; e.SHA256 == "" && e.Match(f, &target) {
				return res("block", "black", i, *e)
			}
		}
	}
	d := res("", "", -1, Entry{})
	return d
}

// NeedsTarget — у списках є записи з lnk_target (тоді ярлик треба спершу просканувати без лікування, щоб узнати ціль).
func NeedsTarget(lists ...*List) bool {
	for _, l := range lists {
		if l == nil {
			continue
		}
		for _, e := range l.Entries {
			if e.LnkTarget != "" {
				return true
			}
		}
	}
	return false
}
