package main

// Що DocScan знайшов у документі (сторінка «Запис»): блок docscan запису виявлення (знахідки з поясненнями, докази — віддалений шаблон,
// DDE, підозрілі місця VBA, ціль ярлика, документи в архіві; правила YARA з описами і місцем спрацювання), код
// макросів і звіт про активний вміст зі сховища watcher-а (<DataDir>\macros\<sha256 документа>.vba.txt і
// .objects.txt) з підсвіченими підозрілими рядками. Сторінки «Об'єкти» і «Об'єкти документа». Лише читання.
// Опис: docscan-project/DOCSCAN.md#web.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"docscan/services/pkg/dsenc"
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// docFull — запис виявлення з блоком docscan повністю.
type docFull struct {
	Docscan *struct {
		Ftype           string            `json:"ftype"`
		Verdict         string            `json:"verdict"`
		Findings        []string          `json:"findings"`
		FindingsText    []string          `json:"findings_text"`
		Evidence        map[string]string `json:"evidence"`
		YaraMatches     []string          `json:"yara_matches"`
		YaraFileMatches []string          `json:"yara_file_matches"`
		YaraDocMatches  []string          `json:"yara_doc_matches"`
		YaraInfoMatches []string          `json:"yara_info_matches"`
		YaraPartMatches []struct {
			Part  string   `json:"part"`
			Rules []string `json:"rules"`
		} `json:"yara_part_matches"`
		YaraDescriptions []struct {
			Rule        string `json:"rule"`
			Description string `json:"description"`
		} `json:"yara_descriptions"`
		Details []struct {
			Rule     string `json:"rule"`
			Finding  string `json:"finding"`
			Severity string `json:"severity"`
			Disarm   string `json:"disarm"`
			Mitre    string `json:"mitre"`
		} `json:"details"`
	} `json:"docscan"`
	YaraFileMatches []string `json:"yara_file_matches"`
	Macro           *struct {
		File     string `json:"file"`
		Size     int64  `json:"size"`
		Uploaded bool   `json:"uploaded"`
	} `json:"macro"`
	Critical *struct {
		Queued    bool     `json:"queued"`
		Fragments int      `json:"fragments"`
		Rules     []string `json:"rules"`
	} `json:"critical"`
	DocFile struct {
		Sha256 string `json:"sha256"`
	} `json:"docfile"`
}

type finding struct{ Name, Severity, Text, Disarm, Mitre string }
type evidence struct{ Label, Value string }
type ruleHit struct{ Rule, Where, Desc string }

// docView — для сторінки запису.
type docView struct {
	Ftype    string
	Findings []finding
	Evidence []evidence
	Rules    []ruleHit
	ObjSHA   string // є код макросів або звіт про об'єкти у сховищі
	Critical string
}

var evidenceLabel = map[string]string{
	"template_url":      "віддалений шаблон (завантажується при відкритті)",
	"dde_command":       "DDE-команда (запуск програми з документа)",
	"vba_evidence":      "підозрілі місця в коді макросів",
	"lnk_target":        "ярлик веде на",
	"lnk_args":          "аргументи ярлика",
	"archive_docs":      "документи в архіві",
	"pdf_launch_target": "PDF /Launch запускає",
}

func (s *server) docView(line []byte) *docView {
	var x docFull
	if json.Unmarshal(bytes.TrimSpace(line), &x) != nil {
		return nil
	}
	v := &docView{}
	if d := x.Docscan; d != nil {
		v.Ftype = d.Ftype
		texts := map[string]string{}
		for i, f := range d.Findings {
			if i < len(d.FindingsText) {
				texts[f] = d.FindingsText[i]
			}
		}
		seen := map[string]bool{}
		for _, dt := range d.Details {
			f := finding{Name: dt.Finding, Severity: dt.Severity, Disarm: dt.Disarm, Mitre: dt.Mitre, Text: texts[dt.Finding]}
			if f.Name == "" {
				f.Name = dt.Rule
			}
			if !seen[f.Name] {
				seen[f.Name] = true
				v.Findings = append(v.Findings, f)
			}
		}
		for _, f := range d.Findings { // знахідки без details (старі записи)
			if !seen[f] {
				seen[f] = true
				v.Findings = append(v.Findings, finding{Name: f, Text: texts[f]})
			}
		}
		keys := make([]string, 0, len(d.Evidence))
		for k := range d.Evidence {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if val := strings.TrimSpace(d.Evidence[k]); val != "" {
				l := evidenceLabel[k]
				if l == "" {
					l = k
				}
				v.Evidence = append(v.Evidence, evidence{l, val})
			}
		}
		desc := map[string]string{}
		for _, yd := range d.YaraDescriptions {
			desc[yd.Rule] = yd.Description
		}
		add := func(rule, where string) {
			v.Rules = append(v.Rules, ruleHit{rule, where, desc[rule]})
		}
		for _, r := range d.YaraFileMatches {
			add(r, "файл")
		}
		for _, r := range d.YaraDocMatches {
			add(r, "текст документа")
		}
		for _, r := range d.YaraMatches {
			add(r, "код макросів")
		}
		for _, pm := range d.YaraPartMatches {
			for _, r := range pm.Rules {
				add(r, "частина: "+pm.Part)
			}
		}
		for _, r := range d.YaraInfoMatches {
			add(r, "інформаційне")
		}
	} else {
		for _, r := range x.YaraFileMatches {
			v.Rules = append(v.Rules, ruleHit{r, "файл", ""})
		}
	}
	sha := strings.ToLower(x.DocFile.Sha256)
	if shaRe.MatchString(sha) {
		if fileExists(filepath.Join(s.p.macroDir(), sha+vbaSuffix)) || fileExists(filepath.Join(s.p.macroDir(), sha+objectsSuffix)) {
			v.ObjSHA = sha
		}
	}
	if c := x.Critical; c != nil && c.Queued {
		v.Critical = strings.Join(c.Rules, ", ")
		if v.Critical == "" {
			v.Critical = "так"
		}
	}
	if v.Ftype == "" && len(v.Findings) == 0 && len(v.Evidence) == 0 && len(v.Rules) == 0 && v.ObjSHA == "" && v.Critical == "" {
		return nil
	}
	return v
}

// ---------------------------------------------------------------- об'єкти документа

const (
	vbaSuffix     = ".vba.txt"     // код макросів (watcher: --docscan-extract)
	objectsSuffix = ".objects.txt" // звіт про активний вміст (watcher: --docscan-objects), розділи "### <вид>: <назва>"
	objectsShown  = 2 << 20        // показуємо перші 2 МБ кожного файлу
)

// suspicious — що підсвічувати в коді VBA (автозапуск, запуск програм, мережа, файли, обфускація, WinAPI).
var suspicious = regexp.MustCompile(`(?i)\b(auto_?open|auto_?close|autoexec|document_open|document_close|workbook_open|workbook_activate|` +
	`shell(execute)?|wscript|cscript|createobject|getobject|callbyname|application\.run|executeexcel4macro|` +
	`urldownloadtofile|xmlhttp|serverxmlhttp|winhttp|adodb\.stream|savetofile|responsebody|` +
	`powershell|cmd(\.exe)?|mshta|rundll32|regsvr32|certutil|bitsadmin|` +
	`environ|kill|filecopy|createtextfile|open\s+.+\s+for\s+(output|binary|append)|` +
	`chrw?b?\s*\(|strreverse|base64|frombase64string|` +
	`declare\s+(ptrsafe\s+)?(function|sub)|lib\s+"|virtualalloc|rtlmovememory|createthread)\b`)

// suspiciousObj — те саме для решти об'єктів: JS у PDF, ярлики, DDE, формули XLM, посилання.
var suspiciousObj = regexp.MustCompile(`(?i)(\beval\s*\(|\bunescape\s*\(|fromcharcode|launchurl|exportdataobject|importdataobject|` +
	`submitform|getannots|util\.printf|collab\.|geticon|media\.newplayer|https?://|\\\\[a-z0-9._-]+\\|` +
	`\b(powershell|cmd|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript)(\.exe)?\b|` +
	`-enc(odedcommand)?\b|\biex\b|downloadstring|downloadfile|\b(exec|call|register)\s*\(|\.(exe|ps1|vbs|js|hta|scr|bat)\b)`)

// objKinds — підписи видів об'єктів (розділи звіту): повний і короткий (тег у списку).
var objKinds = map[string][2]string{
	"vba":          {"Код макросів VBA", "VBA"},
	"pdf-js":       {"JavaScript у PDF (і в XFA-формі)", "JS у PDF"},
	"pdf-launch":   {"PDF /Launch — запуск програми", "Launch"},
	"pdf-embedded": {"Файл, вбудований у PDF", "файл у PDF"},
	"pdf-uri":      {"Посилання в PDF", "посилання PDF"},
	"lnk":          {"Ярлик", "ярлик"},
	"dde":          {"DDE-поле (запуск програми з документа)", "DDE"},
	"xlm":          {"Формули Excel 4.0 (XLM)", "XLM"},
	"external":     {"Зовнішнє посилання", "посилання"},
	"package":      {"OLE-пакет (вбудований файл)", "OLE-пакет"},
	"embedded":     {"Вбудований OLE-об'єкт", "OLE-об'єкт"},
	"activex":      {"Елемент ActiveX", "ActiveX"},
	"equation":     {"Equation Editor", "Equation"},
	"altchunk":     {"altChunk — імпортований документ", "altChunk"},
	"archive":      {"Архів", "архів"},
	"onenote":      {"Файл, вбудований в OneNote", "файл в OneNote"},
	"encrypted":    {"Шифрування документа", "шифрування"},
}

func kindName(k string, short bool) string {
	if n, ok := objKinds[k]; ok {
		if short {
			return n[1]
		}
		return n[0]
	}
	return k
}

type codeLine struct {
	N    int
	Text string
	Hit  bool
}

type objSection struct {
	Kind, Name, Title string
	Lines             []codeLine
	Hits              int
}

// highlight — рядки тексту з позначкою підозрілих; words — лічильник збігів (для VBA).
func highlight(text string, re *regexp.Regexp, words map[string]int) ([]codeLine, int) {
	var lines []codeLine
	hits := 0
	for i, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		cl := codeLine{N: i + 1, Text: l}
		if m := re.FindAllString(l, -1); m != nil {
			cl.Hit = true
			hits++
			for _, w := range m {
				if f := strings.Fields(w); words != nil && len(f) > 0 {
					words[strings.ToLower(f[0])]++
				}
			}
		}
		lines = append(lines, cl)
	}
	return lines, hits
}

// readStored — файл сховища (перші objectsShown байт, без BOM, переводи рядків \n); "" — немає.
func readStored(f string) (text string, truncated bool, st os.FileInfo) {
	st, err := os.Stat(f)
	if err != nil {
		return "", false, nil
	}
	b, err := dsenc.ReadFile(f) // the store is encrypted (pkg/dsenc); files of older versions are in clear
	if err != nil {
		return "", false, nil
	}
	if len(b) > objectsShown {
		b, truncated = b[:objectsShown], true
	}
	return strings.ReplaceAll(strings.TrimPrefix(string(b), "\ufeff"), "\r\n", "\n"), truncated, st
}

// parseObjects — розділи звіту "### <вид>: <назва>" (рядки "# ..." до першого розділу — заголовок файлу).
func parseObjects(text string) []objSection {
	var out []objSection
	var body []string
	flush := func() {
		for len(body) > 0 && strings.TrimSpace(body[len(body)-1]) == "" {
			body = body[:len(body)-1] // a section with only its title: no empty code box (it showed a lone "1")
		}
		if len(out) > 0 && len(body) > 0 {
			out[len(out)-1].Lines, out[len(out)-1].Hits = highlight(strings.Join(body, "\n"), suspiciousObj, nil)
		}
		body = nil
	}
	for _, l := range strings.Split(text, "\n") {
		if h, ok := strings.CutPrefix(l, "### "); ok {
			flush()
			k, t, _ := strings.Cut(h, ": ")
			out = append(out, objSection{Kind: k, Name: kindName(k, false), Title: t})
		} else if len(out) > 0 {
			if strings.HasPrefix(l, " ###") { // yara екранує так рядки вмісту, схожі на заголовок
				l = l[1:]
			}
			body = append(body, l)
		}
	}
	flush()
	return out
}

type objData struct {
	SHA      string
	Time     time.Time
	Sections []objSection
	Words    []kv // підозрілі слова в коді VBA
	Truncate bool
	Recs     []rec
}

func (s *server) object(q *req) {
	sha := strings.ToLower(strings.TrimSpace(q.r.FormValue("sha")))
	if !shaRe.MatchString(sha) {
		s.render(q, "object", "Об'єкти", errors.New("потрібен sha256 документа"))
		return
	}
	d := objData{SHA: sha}
	words := map[string]int{}
	if text, tr, st := readStored(filepath.Join(s.p.macroDir(), sha+vbaSuffix)); st != nil {
		sec := objSection{Kind: "vba", Name: kindName("vba", false), Title: mb(st.Size())}
		sec.Lines, sec.Hits = highlight(text, suspicious, words)
		d.Sections, d.Time, d.Truncate = append(d.Sections, sec), st.ModTime(), tr
	}
	if text, tr, st := readStored(filepath.Join(s.p.macroDir(), sha+objectsSuffix)); st != nil {
		d.Sections = append(d.Sections, parseObjects(text)...)
		d.Truncate = d.Truncate || tr
		if st.ModTime().After(d.Time) {
			d.Time = st.ModTime()
		}
	}
	if len(d.Sections) == 0 {
		s.render(q, "object", "Об'єкти", errors.New("об'єктів цього документа немає в "+s.p.macroDir()+" (зберігаються 90 днів / до 500 МБ)"))
		return
	}
	for k, n := range words {
		d.Words = append(d.Words, kv{k, n})
	}
	sort.Slice(d.Words, func(i, j int) bool {
		return d.Words[i].N > d.Words[j].N || d.Words[i].N == d.Words[j].N && d.Words[i].K < d.Words[j].K
	})
	d.Recs, _ = s.readRecords(filter{verdict: "all", text: sha}, 0, 20)
	s.render(q, "object", "Об'єкти документа", d)
}

type objItem struct {
	SHA   string
	Size  int64
	Time  time.Time
	Kinds []string
	Rec   *rec
}

const objListMax = 500

func (s *server) objects(q *req) {
	ents, _ := os.ReadDir(s.p.macroDir())
	by := map[string]*objItem{}
	var items []*objItem
	for _, e := range ents {
		n := e.Name()
		sha, kind := strings.TrimSuffix(n, vbaSuffix), "vba"
		if sha == n {
			sha, kind = strings.TrimSuffix(n, objectsSuffix), ""
		}
		st, err := e.Info()
		if e.IsDir() || sha == n || !shaRe.MatchString(sha) || err != nil {
			continue
		}
		it := by[sha]
		if it == nil {
			it = &objItem{SHA: sha}
			by[sha] = it
			items = append(items, it)
		}
		it.Size += st.Size()
		if st.ModTime().After(it.Time) {
			it.Time = st.ModTime()
		}
		if kind != "" {
			it.Kinds = append([]string{kindName(kind, true)}, it.Kinds...)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Time.After(items[j].Time) })
	if len(items) > objListMax {
		items = items[:objListMax]
	}
	recs, _ := s.readRecords(filter{verdict: "all"}, 0, maxScan)
	bySHA := map[string]*rec{}
	for i := range recs {
		if k := strings.ToLower(recs[i].SHA); k != "" && bySHA[k] == nil {
			bySHA[k] = &recs[i]
		}
	}
	for _, it := range items {
		it.Rec = bySHA[it.SHA]
		if text, _, st := readStored(filepath.Join(s.p.macroDir(), it.SHA+objectsSuffix)); st != nil {
			seen := map[string]bool{}
			for _, sec := range parseObjects(text) {
				if n := kindName(sec.Kind, true); !seen[n] {
					seen[n] = true
					it.Kinds = append(it.Kinds, n)
				}
			}
		}
	}
	s.render(q, "objects", "Об'єкти", struct {
		Items []*objItem
		Dir   string
		Max   int
	}{items, s.p.macroDir(), objListMax})
}
