package main

// Сторінка «Винятки»: файли, які DocScan не перевіряє (програма за шляхом, ярлик на мережеву теку, файл за sha256);
// усе інше перевіряється YARA-правилами. Записи організації (lists\whitelist.json, з дзеркала) — лише перегляд;
// записи цього ПК (whitelist.local.json) watcher застосовує разом із записами організації, дзеркало їх не
// перезаписує. Типовий випадок: свою програму забрано в карантин -> на записі виявлення «Дозволити і повернути
// файл»: path + sha256 у винятки, файл — назад на місце. Опис: docscan-project/DOCSCAN.md#lists.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"docscan/services/pkg/dsenc"
	"docscan/services/pkg/orglists"
	"docscan/services/pkg/safefs"
)

const listsTitle = "Винятки"

// listsReload — watcher перечитує винятки не частіше разу на 2 с: файл, повернутий раніше, знову пішов би в карантин.
const listsReload = 3 * time.Second

func readList(file string) (*orglists.List, error) {
	b, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return &orglists.List{Schema: orglists.Schema}, nil
	}
	if err != nil {
		return nil, err
	}
	return orglists.Parse(b)
}

// writeLocalList — перевірка тим самим кодом, що watcher (orglists.ParseNew: лише sha256), потім запис.
func writeLocalList(p paths, l *orglists.List) error {
	l.Schema, l.Serial = orglists.Schema, time.Now().Unix()
	if l.Description == "" {
		l.Description = "Local exceptions of this PC (DocScan web interface)"
	}
	if l.Entries == nil {
		l.Entries = []orglists.Entry{}
	}
	b, _ := json.MarshalIndent(l, "", "  ")
	if _, err := orglists.ParseNew(b); err != nil {
		return err
	}
	os.MkdirAll(p.listsDir(), 0o755)
	err := writeFileAtomic(p.listFile(true), append(b, '\n'), 0o644)
	markWeb(p.listFile(true))
	return err
}

func entryText(e orglists.Entry) string {
	return fmt.Sprintf("sha256=%q comment=%q", e.SHA256, e.Comment)
}

// addLocal — запис у винятки цього ПК і аудит.
func (s *server) addLocal(q *req, e orglists.Entry) error {
	l, err := readList(s.p.listFile(true))
	if err != nil {
		return fmt.Errorf("локальні винятки зламані: %v", err)
	}
	l.Entries = append(l.Entries, e)
	if err := writeLocalList(s.p, l); err != nil {
		return fmt.Errorf("не збережено: %v", err)
	}
	s.audit(q.r, q.user(), "local-white-added", entryText(e))
	return nil
}

// putBack — копія з карантину src на місце dst (replace — замінити файл, що вже там є: знешкоджену копію
// документа), після чого копія з карантину зникає.
func putBack(src, dst string, replace bool) error {
	b, err := dsenc.ReadFile(src)
	if err != nil {
		return err
	}
	// dst is in a folder the user owns: written by one checked handle (pkg/safefs) — a junction on the way does
	// not make the service (SYSTEM) write the file somewhere else
	if replace {
		f, err := safefs.Open(dst, true)
		if errors.Is(err, safefs.ErrBusy) {
			return fmt.Errorf("файл відкритий в іншій програмі")
		}
		if err != nil {
			return err
		}
		err = f.Replace(b)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f, err := safefs.CreateNew(dst)
		if err != nil {
			return err
		}
		if err := f.Write(b); err != nil {
			f.Delete()
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return os.Remove(src)
}

// ---------------------------------------------------------------- сторінка

type listView struct {
	File, Error string
	Entries     []orglists.Entry
	Ignored     []string // старі записи (шлях / ціль ярлика), які більше не діють
	Serial      int64
}

type exData struct {
	Local, Mirror listView
	// форма «Додати виняток» (з посилання на запис виявлення — шлях для довідки, sha256, чи файл у карантині)
	Path, SHA, Comment string
	F, O               string
	Quarantined        bool
}

func (s *server) view(local bool) listView {
	v := listView{File: s.p.listFile(local)}
	l, err := readList(v.File)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	v.Serial, v.Entries, v.Ignored = l.Serial, l.Entries, l.Ignored
	return v
}

func (s *server) exData() exData {
	return exData{Local: s.view(true), Mirror: s.view(false)}
}

func (s *server) exceptions(q *req) {
	f := q.r.FormValue
	d := s.exData()
	d.Path, d.SHA = f("path"), f("sha")
	if f("f") != "" {
		if _, x, err := s.recordLine(f("f"), f("o")); err == nil {
			d.F, d.O = f("f"), f("o")
			d.Path, d.SHA = x.DocFile.Path, x.DocFile.Sha256
			d.Quarantined = x.Disarm == "quarantined"
			d.Comment = "allowed after a detection: " + x.DocFile.Name
		}
	}
	s.render(q, "exceptions", listsTitle, d)
}

func (s *server) exceptionAdd(q *req) {
	if q.r.Method != "POST" {
		s.back(q, "/exceptions", "")
		return
	}
	// виняток — лише за sha256: змінений файл (нова версія) знову перевірятиметься; шлях — лише в коментарі
	in, err := parseExceptionAdd(q.r)
	comment := in.Comment
	if in.Path != "" && !strings.Contains(comment, in.Path) {
		comment += " (" + in.Path + ")"
	}
	e := orglists.Entry{SHA256: in.SHA256, Comment: comment, Added: time.Now().Format("2006-01-02"), By: q.user()}
	if err == nil {
		err = s.addLocal(q, e)
	}
	if err != nil {
		d := s.exData()
		d.Path, d.SHA, d.Comment, d.F, d.O = in.Path, in.SHA256, in.Comment, in.F, in.O
		d.Quarantined = in.Restore
		s.renderErr(q, "exceptions", listsTitle, d, err)
		return
	}
	msg := "додано у винятки: файл не перевірятиметься (watcher застосує за кілька секунд)"
	if in.Restore && in.F != "" {
		time.Sleep(listsReload)
		where, err := s.restore(in.F, in.O)
		if err != nil {
			s.audit(q.r, q.user(), "restore-failed", err.Error())
			s.back(q, "/exceptions", msg+"; файл НЕ повернуто: "+s.userErr("повернення", err))
			return
		}
		s.audit(q.r, q.user(), "restored", where)
		msg += "; файл повернуто з карантину: " + where
	}
	s.back(q, "/exceptions", msg)
}

func (s *server) exceptionRemove(q *req) {
	if q.r.Method != "POST" {
		s.back(q, "/exceptions", "")
		return
	}
	i, err := strconv.Atoi(q.r.FormValue("i"))
	l, lerr := readList(s.p.listFile(true))
	if err != nil || lerr != nil || i < 0 || i >= len(l.Entries) {
		s.back(q, "/exceptions", "запис не знайдено (сторінку оновлено)")
		return
	}
	e := l.Entries[i]
	l.Entries = append(l.Entries[:i], l.Entries[i+1:]...)
	if err := writeLocalList(s.p, l); err != nil {
		s.render(q, "exceptions", listsTitle, err)
		return
	}
	s.audit(q.r, q.user(), "local-white-removed", entryText(e))
	s.back(q, "/exceptions", "запис прибрано")
}

// restore — файл запису виявлення з карантину на місце: копія <ім'я>.<N>.docscan-bak з тим самим sha256.
// Місце вже зайняте — не перезаписує.
func (s *server) restore(fs, os_ string) (string, error) {
	_, x, err := s.recordLine(fs, os_)
	if err != nil {
		return "", err
	}
	dst, sha := x.DocFile.Path, strings.ToLower(x.DocFile.Sha256)
	if x.Disarm != "quarantined" || dst == "" || sha == "" {
		return "", errors.New("у цього запису немає файлу в карантині")
	}
	if _, err := os.Lstat(dst); err == nil {
		return "", fmt.Errorf("%s уже існує — не перезаписано", dst)
	}
	base := baseOf(dst)
	cands, _ := filepath.Glob(filepath.Join(s.p.quarantine(), globEscape(base)+".*.docscan-bak"))
	for _, c := range cands {
		if h, err := bakSHA(c); err == nil && h == sha {
			return dst, putBack(c, dst, false)
		}
	}
	return "", fmt.Errorf("у карантині немає копії %s з sha256 %s (вже повернуто або видалено?)", base, sha)
}
