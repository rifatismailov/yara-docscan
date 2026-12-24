package main

// Опис: docscan-project/DOCSCAN.md#web — форми POST: які поля приймаються і що в них може бути.
//
// Кожна дія (POST) приймає лише свої поля (formFields; плюс csrf і confirm_pw): невідоме поле або параметр в
// адресі — 400, до хендлера запит не доходить. Значення розбираються в типізовані запити (*Req) з перевіркою
// формату: sha256 — 64 шістнадцяткові цифри, перелічувані значення — лише відомі, шляхи — повні, без шляхів
// пристроїв (\\?\, \\.\) і керівних символів, довжини обмежені. Хендлер працює лише з уже перевіреним запитом.
// Помилки системи користувачу показуються узагальнено (userErr), подробиці — у журналі вебу.

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"docscan/services/pkg/safefs"
)

// formFields — поля кожної дії POST (сторінка підтвердження скану з видаленням повторює поля форми + confirm).
var formFields = map[string][]string{
	"/logout":             {},
	"/updates/check":      {},
	"/exceptions/add":     {"f", "o", "sha", "path", "comment", "restore"},
	"/exceptions/remove":  {"i"},
	"/quarantine/restore": {"name", "replace"},
	"/quarantine/delete":  {"name", "confirm"},
	"/scan/stop":          {"id"},
	"/scan/start":         {"kind", "root", "docs_root", "cur", "pick", "action", "confirm"},
	"/scan/usb":           {"usb"},
	"/mode":               {"mode"},
	"/updates": {"mode", "mirror", "repo", "every", "window", "rules_off", "rules_mirror", "rules_repo", "extra_keys",
		"lists_url", "lists_keys", "lists_every", "lists_token", "lists_token_clear"},
}

const (
	maxPicks   = 256  // позначених тек / файлів в одному скані
	maxPathLen = 4096 // символів у шляху
	maxComment = 300  // символів у коментарі винятку
)

// checkFields — поля POST r: лише дозволені для його адреси, без параметрів в адресі.
func checkFields(r *http.Request) error {
	allowed, ok := formFields[r.URL.Path]
	if !ok {
		return errors.New("ця адреса не приймає форм")
	}
	if r.URL.RawQuery != "" {
		return errors.New("параметри в адресі форми не приймаються")
	}
	for k := range r.PostForm {
		if k == "csrf" || k == confirmField {
			continue
		}
		known := false
		for _, a := range allowed {
			if k == a {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("невідоме поле форми %q", k)
		}
	}
	return nil
}

// cleanText — без керівних символів (у коментарях і шляхах, що йдуть у журнали та Wazuh), не довший за max символів.
func cleanText(s string, max int) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, strings.TrimSpace(s))
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

// exceptionAddReq — /exceptions/add (sha256 перевіряє shaRe з document.go).
type exceptionAddReq struct {
	SHA256, Comment, Path string
	F, O                  string // запис виявлення, з якого прийшли (для повернення з карантину)
	Restore               bool
}

func parseExceptionAdd(r *http.Request) (exceptionAddReq, error) {
	q := exceptionAddReq{
		SHA256:  strings.ToLower(strings.TrimSpace(r.PostFormValue("sha"))),
		Comment: cleanText(r.PostFormValue("comment"), maxComment),
		Path:    cleanText(r.PostFormValue("path"), maxPathLen),
		F:       r.PostFormValue("f"), O: r.PostFormValue("o"),
		Restore: r.PostFormValue("restore") == "on",
	}
	if q.SHA256 == "" {
		return q, errors.New("не збережено: потрібен sha256 файлу — виняток лише за вмістом (Get-FileHash <файл>)")
	}
	if !shaRe.MatchString(q.SHA256) {
		return q, errors.New("не збережено: sha256 — 64 шістнадцяткові цифри")
	}
	return q, nil
}

// scanStartReq — /scan/start: що сканувати (kind + шляхи) і що робити зі знайденим.
type scanStartReq struct {
	Kind, Action string // Action: detect | cure | delete
	DocsRoots    []string
	Root         string
	Picks        []string // kind=path: позначені (або відкрита тека cur)
	Confirm      bool
}

func parseScanStart(r *http.Request) (scanStartReq, error) {
	q := scanStartReq{Kind: r.PostFormValue("kind"), Action: r.PostFormValue("action"),
		DocsRoots: r.PostForm["docs_root"], Root: r.PostFormValue("root"), Picks: r.PostForm["pick"],
		Confirm: r.PostFormValue("confirm") == "on"}
	switch q.Kind {
	case "docs", "drive", "path":
	default:
		return q, errors.New("невідомий вид скану")
	}
	switch q.Action {
	case "":
		q.Action = "cure" // старі форми без поля: як режим DocScan
	case "detect", "cure", "delete":
	default:
		return q, errors.New("невідома дія зі знайденими загрозами")
	}
	if len(q.Picks) == 0 && r.PostFormValue("cur") != "" {
		q.Picks = []string{r.PostFormValue("cur")}
	}
	if len(q.Picks) > maxPicks {
		return q, fmt.Errorf("забагато позначено (%d, можна до %d) — виберіть теки вище", len(q.Picks), maxPicks)
	}
	for i, p := range q.Picks {
		p = strings.TrimSpace(p)
		if err := checkPath(p); err != nil {
			return q, err
		}
		q.Picks[i] = p
	}
	for _, p := range append([]string{q.Root}, q.DocsRoots...) {
		if p != "" && checkPath(p) != nil {
			return q, errors.New("неправильний диск")
		}
	}
	return q, nil
}

// checkPath — шлях з форми: без керівних символів, не задовгий, не шлях пристрою (\\?\, \\.\).
func checkPath(p string) error {
	if p == "" || utf8.RuneCountInString(p) > maxPathLen || !utf8.ValidString(p) {
		return errors.New("неправильний шлях")
	}
	for _, c := range p {
		if unicode.IsControl(c) {
			return errors.New("неправильний шлях: керівні символи")
		}
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) || strings.HasPrefix(p, `//?/`) || strings.HasPrefix(p, `//./`) {
		return fmt.Errorf("%s: шляхи пристроїв не скануються", p)
	}
	return nil
}

// userErr — помилка системи для сторінки: що сталося, узагальнено (подробиці — у журнал вебу).
func (s *server) userErr(what string, err error) string {
	s.log.Log("WARN", "%s: %v", what, err)
	switch {
	case errors.Is(err, safefs.ErrUnsafe):
		return what + ": на місці файлу посилання або junction — нічого не змінено"
	case errors.Is(err, safefs.ErrBusy):
		return what + ": файл відкритий в іншій програмі — закрийте її і спробуйте ще раз"
	case errors.Is(err, fs.ErrNotExist):
		return what + ": файлу немає"
	case errors.Is(err, fs.ErrPermission):
		return what + ": немає доступу"
	case errors.Is(err, fs.ErrExist):
		return what + ": місце зайняте іншим файлом"
	}
	return what + ": помилка (подробиці — у журналі вебу)"
}
