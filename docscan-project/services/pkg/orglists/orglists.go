// Package orglists — винятки (whitelist.json): формат, сувора перевірка і зіставлення файлу з записами. Файл, що
// підпадає під запис, DocScan не перевіряє; усе інше перевіряється YARA-правилами. Спільний для docscan-watcher
// (застосовує винятки), docscan-updater (перевіряє й ставить список організації з дзеркала) і веб-інтерфейсу
// (локальні винятки ПК) — щоб усі вирішували однаково.
//
//	{
//	  "schema": 1,
//	  "serial": 20261121120000,          // номер версії (ставить docscan-updater -SignList; для ручних списків — не обов'язково)
//	  "description": "...",
//	  "entries": [
//	    {"sha256": "<64 hex>", "comment": "наша внутрішня програма"}
//	  ]
//	}
//
// Виняток — ЛИШЕ за вмістом файлу: sha256 (Get-FileHash <файл>). Змінений файл має інший хеш і знову перевіряється.
// Винятків за шляхом (path) і за ціллю ярлика (lnk_target) немає з 2026-12-22: вони пропускали без перевірки будь-який
// файл, покладений у таку теку. Старі підписані списки з такими записами читаються (Parse): записи без sha256
// відкидаються (List.Ignored — у журнал), path / lnk_target поруч із sha256 не враховуються; нові списки (ParseNew:
// -SignList, -CheckList, веб) їх не приймають.
//
// comment / added / by — для людей (навіщо, коли, хто). Регістр літер хешу не важливий.
package orglists

// Опис: docscan-project/DOCSCAN.md#lists — формат і перевірка списків (спільне для всіх служб).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Schema — версія формату.
const Schema = 1

// List — whitelist.json (винятки організації або локальні винятки ПК).
type List struct {
	Schema      int     `json:"schema"`
	Serial      int64   `json:"serial,omitempty"`
	Description string  `json:"description,omitempty"`
	Entries     []Entry `json:"entries"`
	// Ignored — що з файлу не діє (старі записи path / lnk_target): для журналу; у файл не пишеться
	Ignored []string `json:"-"`
}

// Entry — один запис списку: виняток за sha256.
type Entry struct {
	SHA256  string `json:"sha256"`
	Comment string `json:"comment,omitempty"`
	Added   string `json:"added,omitempty"`
	By      string `json:"by,omitempty"`
}

// rawList / rawEntry — що може прийти у файлі (старі списки мали ще path / lnk_target).
type rawList struct {
	Schema      int        `json:"schema"`
	Serial      int64      `json:"serial,omitempty"`
	Description string     `json:"description,omitempty"`
	Entries     []rawEntry `json:"entries"`
}

type rawEntry struct {
	Path      string `json:"path,omitempty"`
	LnkTarget string `json:"lnk_target,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Comment   string `json:"comment,omitempty"`
	Added     string `json:"added,omitempty"`
	By        string `json:"by,omitempty"`
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Parse — суворе читання: невідоме поле, інша схема, неправильний sha256 — помилка з номером запису. Старі записи
// path / lnk_target не діють: без sha256 — відкидаються, поруч із sha256 — не враховуються (List.Ignored).
func Parse(b []byte) (*List, error) {
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	d.DisallowUnknownFields()
	var r rawList
	if err := d.Decode(&r); err != nil {
		return nil, fmt.Errorf("not valid JSON of this format: %w", err)
	}
	if d.More() {
		return nil, fmt.Errorf("extra data after the JSON object")
	}
	if r.Schema != Schema {
		return nil, fmt.Errorf(`"schema" must be %d (got %d)`, Schema, r.Schema)
	}
	if r.Serial < 0 {
		return nil, fmt.Errorf(`"serial" must not be negative`)
	}
	l := &List{Schema: r.Schema, Serial: r.Serial, Description: r.Description, Entries: []Entry{}}
	for i, e := range r.Entries {
		old := e.Path != "" || e.LnkTarget != ""
		if e.SHA256 == "" {
			if !old {
				return nil, fmt.Errorf(`entries[%d]: give "sha256" (Get-FileHash <file>)`, i)
			}
			l.Ignored = append(l.Ignored, fmt.Sprintf("entries[%d] (%s): no sha256 - exceptions by path / shortcut target are not supported any more", i, oldText(e)))
			continue
		}
		sha := strings.ToLower(strings.TrimSpace(e.SHA256))
		if !shaRe.MatchString(sha) {
			return nil, fmt.Errorf("entries[%d]: sha256 %q: expected 64 hex characters (Get-FileHash <file>)", i, e.SHA256)
		}
		if old {
			l.Ignored = append(l.Ignored, fmt.Sprintf("entries[%d]: %s ignored - the exception is by sha256 only", i, oldText(e)))
		}
		l.Entries = append(l.Entries, Entry{SHA256: sha, Comment: e.Comment, Added: e.Added, By: e.By})
	}
	return l, nil
}

// ParseNew — для нового списку (підпис -SignList, перевірка -CheckList, веб): записи path / lnk_target — помилка.
func ParseNew(b []byte) (*List, error) {
	l, err := Parse(b)
	if err == nil && len(l.Ignored) > 0 {
		err = fmt.Errorf("%s", l.Ignored[0])
	}
	return l, err
}

func oldText(e rawEntry) string {
	var p []string
	if e.Path != "" {
		p = append(p, fmt.Sprintf("path %q", e.Path))
	}
	if e.LnkTarget != "" {
		p = append(p, fmt.Sprintf("lnk_target %q", e.LnkTarget))
	}
	return strings.Join(p, ", ")
}

// Allow — номер першого запису з хешем sha (-1 — немає).
func Allow(l *List, sha string) int {
	if l == nil || sha == "" {
		return -1
	}
	for i := range l.Entries {
		if strings.EqualFold(l.Entries[i].SHA256, sha) {
			return i
		}
	}
	return -1
}
