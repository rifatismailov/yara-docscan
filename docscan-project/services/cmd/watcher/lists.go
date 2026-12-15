package main

// Опис: docscan-project/DOCSCAN.md#lists — винятки: застосування до скану.

// Винятки (whitelist.json, формат — services/pkg/orglists). Watcher застосовує їх ДО сканування (scan.go,
// applyLists): файл, що підпадає під запис, не сканується (INFO «виняток»); усе інше перевіряється YARA-правилами.
//
// Два джерела, діють разом: список організації з дзеркала (whitelist.json, ставить docscan-updater) і локальні
// винятки цього ПК (whitelist.local.json, веде веб-інтерфейс; дзеркало їх не перезаписує).
//
// Ціль ярлика (lnk_target) знає лише модуль docscan: якщо в списку є такі записи, ярлик спершу сканується БЕЗ
// лікування, ціль береться зі звіту (evidence.lnk_target). Файли перечитуються, щойно змінились (перезапуск не
// потрібен); зламаний файл не застосовується — лишається попередня справна версія, у watcher.log — ERROR.

import (
	"os"
	"strings"
	"sync"
	"time"

	"docscan/services/pkg/orglists"
)

type listFile struct {
	path  string
	mod   time.Time
	size  int64
	known bool
	ok    *orglists.List // остання справна версія
}

// Lists — винятки; nil — винятків немає (watcher без -Whitelist).
type Lists struct {
	mu      sync.Mutex
	org     listFile // з дзеркала організації
	local   listFile // цього ПК (веб-інтерфейс)
	merged  *orglists.List
	nOrg    int // скільки записів організації на початку merged (решта — локальні)
	log     *Logger
	checked time.Time
	changed bool
}

// localPath — whitelist.json -> whitelist.local.json (та сама тека).
func localPath(p string) string {
	if p == "" {
		return ""
	}
	return strings.TrimSuffix(p, ".json") + ".local.json"
}

// merge — записи організації, потім локальні (nil, якщо обох немає).
func merge(m, loc *orglists.List) (*orglists.List, int) {
	if loc == nil || len(loc.Entries) == 0 {
		if m == nil {
			return nil, 0
		}
		return m, len(m.Entries)
	}
	out := &orglists.List{Schema: orglists.Schema}
	n := 0
	if m != nil {
		out.Serial, out.Entries, n = m.Serial, append(out.Entries, m.Entries...), len(m.Entries)
	}
	out.Entries = append(out.Entries, loc.Entries...)
	return out, n
}

// source — запис з номером i у злитому списку: "mirror" або "local"; і його номер у своєму файлі.
func (l *Lists) source(i int) (string, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i < l.nOrg {
		return "mirror", i
	}
	return "local", i - l.nOrg
}

func newLists(white string, log *Logger) *Lists {
	if white == "" {
		return nil
	}
	l := &Lists{org: listFile{path: white}, local: listFile{path: localPath(white)}, log: log}
	l.get()
	return l
}

// get — поточні винятки (перечитує змінені файли, не частіше разу на 2 с).
func (l *Lists) get() *orglists.List {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.checked) >= 2*time.Second {
		l.checked = time.Now()
		l.reload(&l.org)
		l.reload(&l.local)
		if l.changed {
			l.changed = false
			l.merged, l.nOrg = merge(l.org.ok, l.local.ok)
		}
	}
	return l.merged
}

func (l *Lists) reload(f *listFile) {
	if f.path == "" {
		return
	}
	st, err := os.Stat(f.path)
	if err != nil || !st.Mode().IsRegular() {
		if f.known { // список прибрали (install.ps1 -NoWhitelist)
			f.known, f.ok, l.changed = false, nil, true
			l.log.Log("INFO", "exceptions: %s removed", f.path)
		}
		return
	}
	if f.known && st.ModTime().Equal(f.mod) && st.Size() == f.size {
		return
	}
	f.known, f.mod, f.size = true, st.ModTime(), st.Size()
	b, err := os.ReadFile(f.path)
	if err == nil {
		var lst *orglists.List
		if lst, err = orglists.Parse(b); err == nil {
			f.ok, l.changed = lst, true
			l.log.Log("INFO", "exceptions: %s - %d entries (serial %d)", f.path, len(lst.Entries), lst.Serial)
			return
		}
	}
	if f.ok != nil {
		l.log.Log("ERROR", "exceptions: %s is broken, the previous version stays in force: %v", f.path, err)
	} else {
		l.log.Log("ERROR", "exceptions: %s is broken and not used: %v", f.path, err)
	}
}

// ListHit — виняток, за яким файл не сканувався (у записі для Wazuh: "list").
type ListHit struct {
	List      string `json:"list"`             // white
	Source    string `json:"source,omitempty"` // mirror (список організації) | local (цього ПК, веб-інтерфейс)
	Entry     int    `json:"entry"`            // номер запису (з 0) у своєму файлі
	By        string `json:"by"`               // які поля збіглися: path, lnk_target, sha256
	Comment   string `json:"comment,omitempty"`
	LnkTarget string `json:"lnk_target,omitempty"` // ціль ярлика, якщо її перевіряли
}

// applyLists — винятки ДО сканування. true — файл під винятком (сканування не потрібне, вердикт INFO).
func (w *Watcher) applyLists(r *Record, path, sha string, wk *worker) bool {
	white := w.lists.get()
	if white == nil {
		return false
	}
	f := orglists.File{Path: path, SHA256: sha}
	if f.IsLnk() && orglists.NeedsTarget(white) {
		f.Target = func() string { // ціль ярлика знає модуль docscan: скан БЕЗ лікування
			so := w.invokeScan(path, false, false, false, wk)
			if so.ds != nil {
				return so.ds.Evidence.LnkTarget
			}
			return ""
		}
	}
	i, target := orglists.Allow(white, f)
	if i < 0 {
		return false
	}
	e := white.Entries[i]
	var by []string
	if e.Path != "" {
		by = append(by, "path")
	}
	if e.LnkTarget != "" {
		by = append(by, "lnk_target")
	}
	if e.SHA256 != "" {
		by = append(by, "sha256")
	}
	src, idx := w.lists.source(i)
	r.List = &ListHit{List: "white", Source: src, Entry: idx, By: strings.Join(by, "+"), Comment: e.Comment, LnkTarget: target}
	r.Verdict = "INFO"
	return true
}
