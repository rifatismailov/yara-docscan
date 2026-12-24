package main

// HTTP: заголовки безпеки, перевірка Host (лише наші імена на порту з'єднання — від DNS rebinding), сесія
// (cookie Secure; HttpOnly; SameSite=Strict), CSRF-токен у кожній формі POST, пароль Windows ще раз для небезпечних
// дій (auth.go: needsConfirm), дії по одній (м'ютекс), маршрути і вивід сторінок. Опис: docscan-project/DOCSCAN.md#web.

import (
	"crypto/subtle"
	"embed"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed templates/*.html static/*
var assets embed.FS

type server struct {
	p      paths
	listen string
	port   string
	host   string
	log    *logger
	tpl    *template.Template
	ss     *sessions
	lim    *limiter
	acc    accounts // перевірка облікових записів Windows (тести підставляють свою)
	// owner — під ким працює браузер з'єднання (адреса клієнта, порт вебу) і чи це адміністратор (connOwner)
	owner func(remote string, port int) (account string, admin bool)
	mu    sync.Mutex // дії (POST) по одній
	// checkCfg — перевірка updater.json (за замовчуванням docscan-updater -CheckConfig; тести підміняють)
	checkCfg func(file string) error
}

func newServer(p paths, listen string, lg *logger) (*server, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	s := &server{p: p, listen: listen, port: port, host: host, log: lg, ss: &sessions{m: map[string]*session{}}, lim: &limiter{}, acc: newAccounts(), owner: connOwner}
	s.tpl, err = template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return s, nil
}

var funcs = template.FuncMap{
	"q":    url.QueryEscape,
	"join": strings.Join,
	"short": func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	},
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02 15:04:05")
	},
	"add":       func(a, b int) int { return a + b },
	"hasPrefix": strings.HasPrefix,
	"mb":        mb,
	"pair":      func(a, b any) []any { return []any{a, b} }, // два аргументи у вкладений шаблон (сторінка + дані)
}

// routes — сторінки й дії після входу.
var routes = map[string]func(*server, *req){
	"/":                   (*server).status,
	"/detections":         (*server).detections,
	"/record":             (*server).record,
	"/logs":               (*server).logs,
	"/objects":            (*server).objects,
	"/object":             (*server).object,
	"/scan":               (*server).scanPage,
	"/scan/start":         (*server).scanStart,
	"/scan/stop":          (*server).scanStop,
	"/scan/usb":           (*server).scanUSB,
	"/scan/browse":        (*server).browse,
	"/mode":               (*server).mode,
	"/exceptions":         (*server).exceptions,
	"/exceptions/add":     (*server).exceptionAdd,
	"/exceptions/remove":  (*server).exceptionRemove,
	"/quarantine":         (*server).quarantinePage,
	"/quarantine/restore": (*server).quarantineRestore,
	"/quarantine/delete":  (*server).quarantineDelete,
	"/updates":            (*server).updates,
	"/updates/check":      (*server).updatesCheck,
	"/logout":             (*server).logout,
}

// localPort — порт, на який прийшов запит (8741 або 443); без з'єднання (тести) — порт -Listen.
func (s *server) localPort(r *http.Request) string {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if _, p, err := net.SplitHostPort(a.String()); err == nil {
			return p
		}
	}
	return s.port
}

// hostOK — Host запиту: лише наші імена і саме той порт, на який прийшло з'єднання (сторінка з іншого «домену»,
// що вказує на 127.0.0.1, не пройде — DNS rebinding). На 443 браузер порт у Host не пише.
func (s *server) hostOK(h, port string) bool {
	name, hp, err := net.SplitHostPort(h)
	if err != nil {
		name, hp = strings.Trim(h, "[]"), "443"
	}
	if hp != port {
		return false
	}
	for _, ok := range []string{WebName, "127.0.0.1", "localhost", "::1"} {
		if strings.EqualFold(name, ok) {
			return true
		}
	}
	return false
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	if !s.hostOK(r.Host, s.localPort(r)) {
		http.Error(w, "use "+webURL(s.localPort(r))+" or https://127.0.0.1:"+s.port+"/", http.StatusMisdirectedRequest)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/static/") {
		w.Header().Set("Cache-Control", "max-age=3600")
		http.FileServer(http.FS(assets)).ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/login" {
		s.login(w, r)
		return
	}
	var tok string
	var ss *session
	if c, err := r.Cookie(sessionCookie); err == nil {
		tok, ss = c.Value, s.ss.get(c.Value, time.Now())
	}
	if ss == nil {
		if r.Method == http.MethodPost {
			s.errorPage(w, http.StatusUnauthorized, "сесію завершено — увійдіть знову", "/login")
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	// сесія — лише з того самого облікового запису Windows (cookie, взяту з іншого сеансу, не приймаємо)
	if owner, _ := s.ownerOf(r); !strings.EqualFold(owner, ss.account) {
		s.audit(r, ss.account, "session-refused", "the session of "+ss.account+" used from the Windows session of "+orNone(owner))
		s.errorPage(w, http.StatusForbidden, "ця сесія належить іншому обліковому запису Windows — увійдіть знову", "/login")
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		if err := r.ParseForm(); err != nil {
			s.errorPage(w, http.StatusBadRequest, "форму не прочитано (завелика чи пошкоджена)", "/")
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(ss.csrf)) != 1 {
			s.errorPage(w, http.StatusForbidden, "форма застаріла — оновіть сторінку", "/")
			return
		}
		// лише поля цієї дії (forms.go): невідоме поле чи параметр в адресі — до хендлера не доходить
		if err := checkFields(r); err != nil {
			s.errorPage(w, http.StatusBadRequest, "форму не прийнято: "+err.Error(), "/")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	h := routes[r.URL.Path]
	if h == nil {
		s.errorPage(w, http.StatusNotFound, "такої сторінки немає", "/")
		return
	}
	q := &req{w: w, r: r, tok: tok, ss: ss}
	if r.Method == http.MethodPost {
		if back, need := needsConfirm(r); need && !s.confirm(q, back) {
			return
		}
	}
	h(s, q)
}

type req struct {
	w   http.ResponseWriter
	r   *http.Request
	tok string
	ss  *session
}

// user — хто увійшов (ПК\user), для аудиту і списків.
func (q *req) user() string {
	if q.ss == nil {
		return ""
	}
	return q.ss.account
}

// page — спільні дані сторінки.
type page struct {
	Title, Path, CSRF, Flash, Error, Host string
	User                                  string // ПК\user, хто увійшов
	Refresh                               int    // с: сторінка оновлюється сама (іде скан)
	Now                                   time.Time
	Data                                  any
}

// render — сторінка; data, що є помилкою, — сторінка з повідомленням про помилку.
func (s *server) render(q *req, name, title string, data any) {
	if e, ok := data.(error); ok {
		s.renderErr(q, name, title, nil, e)
		return
	}
	s.renderErr(q, name, title, data, nil)
}

// renderErr — сторінка з даними і помилкою (дані форми не губляться).
func (s *server) renderErr(q *req, name, title string, data any, e error) {
	p := page{Title: title, Path: q.r.URL.Path, Flash: q.r.FormValue("flash"), Host: s.host, Now: time.Now(), Data: data}
	if e != nil {
		p.Error = e.Error()
	} else {
		// після відмови в дії (redirect, auth.go: confirm); лише наші повідомлення — не довільний текст з посилання
		if m := q.r.FormValue("err"); strings.HasPrefix(m, "не виконано: ") {
			p.Error = m
		}
	}
	if q.ss != nil {
		p.CSRF, p.User = q.ss.csrf, q.ss.account
	}
	if rf, ok := data.(interface{ refresh() int }); ok {
		p.Refresh = rf.refresh()
	}
	q.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tpl.ExecuteTemplate(q.w, name, p); err != nil {
		s.log.Log("ERROR", "template %s: %v", name, err)
	}
}

// back — після дії: назад на сторінку з повідомленням (redirect, щоб оновлення сторінки не повторило дію).
func (s *server) back(q *req, to, flash string) {
	if flash != "" {
		sep := "?"
		if strings.Contains(to, "?") {
			sep = "&"
		}
		to += sep + "flash=" + url.QueryEscape(flash)
	}
	http.Redirect(q.w, q.r, to, http.StatusSeeOther)
}

// mb — розмір для людини: КБ до мегабайта, далі МБ.
func mb(b int64) string {
	if b < 1<<20 {
		return fmt.Sprintf("%.0f КБ", float64(b)/1024)
	}
	return fmt.Sprintf("%.1f МБ", float64(b)/(1<<20))
}

// errorPage — сторінка помилки (400 / 401 / 403 / 404) в оформленні вебу; msg — лише наші тексти, без помилок системи.
func (s *server) errorPage(w http.ResponseWriter, code int, msg, back string) {
	titles := map[int]string{http.StatusBadRequest: "Запит не прийнято", http.StatusUnauthorized: "Потрібен вхід",
		http.StatusForbidden: "Заборонено", http.StatusNotFound: "Не знайдено"}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	d := struct {
		Code             int
		Title, Msg, Back string
	}{code, titles[code], msg, back}
	if err := s.tpl.ExecuteTemplate(w, "error", d); err != nil {
		fmt.Fprintf(w, "%d %s", code, msg)
	}
}
