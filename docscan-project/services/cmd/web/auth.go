package main

// Вхід — лише адміністратор цього ПК і лише з його сеансу Windows (опис: docscan-project/DOCSCAN.md#web-auth):
//   1. браузер працює під обліковим записом із групи «Адміністратори» (власник з'єднання, winuser_windows.go);
//   2. у форму вводять САМЕ цей обліковий запис і його пароль Windows — перевіряє сама Windows (LogonUser,
//      accounts_windows.go); DocScan не зберігає жодних паролів;
//   3. кожен запит сесії — з того самого облікового запису Windows (cookie з іншого сеансу не діє).
// Небезпечні дії (режим, винятки, карантин, оновлення, знімні носії, скан із видаленням) вимагають пароль Windows ще
// раз навіть у відкритій сесії (confirm): програма, що працює під тим самим користувачем, без пароля нічого не змінить.
// Сесії — у пам'яті служби (перезапуск = вийти).

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "docscan_session"
	preCookie     = "docscan_login" // токен форми входу (подвійна відправка: cookie + поле форми)
	confirmField  = "confirm_pw"    // поле форми з паролем Windows для небезпечної дії
	sessionIdle   = 30 * time.Minute
	maxSessions   = 32
)

// accounts — перевірка облікового запису Windows (accounts_windows.go; тести підставляють свою).
type accounts interface {
	// Logon — ім'я (user, ПК\user, .\user або пошта облікового запису Microsoft) і пароль. Повертає обліковий запис
	// у вигляді ПК\user; errNotAllowed — пароль правильний, але запис не в групі «Адміністратори».
	Logon(name, password string) (account string, err error)
}

var (
	errBadLogon   = errors.New("неправильний користувач або пароль Windows")
	errNotAllowed = errors.New("цей обліковий запис Windows — не адміністратор: веб DocScan лише для адміністраторів")
)

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------- сесії і спроби входу

type session struct {
	csrf    string
	account string // ПК\user — хто увійшов (у кожен запис аудиту)
	name    string // ім'я, як його ввели (обліковий запис Microsoft — пошта): ним же перевіряється підтвердження
	seen    time.Time
}

type sessions struct {
	mu sync.Mutex
	m  map[string]*session
}

func (s *sessions) add(account, name string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if now.Sub(v.seen) > sessionIdle {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxSessions { // найстаріша сесія виходить
		var old string
		for k, v := range s.m {
			if old == "" || v.seen.Before(s.m[old].seen) {
				old = k
			}
		}
		delete(s.m, old)
	}
	tok := randomToken()
	s.m[tok] = &session{csrf: randomToken(), account: account, name: name, seen: now}
	return tok
}

func (s *sessions) get(tok string, now time.Time) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.m[tok]
	if v == nil {
		return nil
	}
	if now.Sub(v.seen) > sessionIdle {
		delete(s.m, tok)
		return nil
	}
	v.seen = now
	return v
}

func (s *sessions) end(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, tok)
}

// limiter — невдалі входи й підтвердження (усі з 127.0.0.1, тому лічильник один): після 3 невдалих кожна наступна
// спроба чекає 2^(n-3) с, до 15 хв; вдала скидає. Політика блокування облікових записів Windows діє окремо.
type limiter struct {
	mu    sync.Mutex
	fails int
	until time.Time
}

// wait — скільки ще чекати до наступної спроби (0 — можна).
func (l *limiter) wait(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.until) {
		return l.until.Sub(now)
	}
	return 0
}

// fail — невдала спроба; повертає, на скільки вхід тепер заблоковано (0 — ще ні).
func (l *limiter) fail(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails++
	if l.fails >= 3 {
		d := time.Second << min(l.fails-3, 10)
		if d > 15*time.Minute {
			d = 15 * time.Minute
		}
		l.until = now.Add(d)
		return d
	}
	return 0
}

func (l *limiter) failures() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fails
}

func (l *limiter) ok() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails, l.until = 0, time.Time{}
}

// ---------------------------------------------------------------- сторінки: вхід, вихід

type loginData struct {
	Next, Pre, Err, Name string
	Owner                string // під ким працює браузер (ПК\user); "" — невідомо
	OwnerAdmin           bool
}

// ownerOf — обліковий запис Windows, під яким працює браузер цього запиту, і чи це адміністратор.
func (s *server) ownerOf(r *http.Request) (string, bool) {
	port, _ := strconv.Atoi(s.localPort(r))
	return s.owner(r.RemoteAddr, port)
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	q := &req{w: w, r: r}
	show := func(d loginData, code int) {
		if c, err := r.Cookie(preCookie); d.Pre == "" && err == nil && len(c.Value) >= 32 {
			d.Pre = c.Value
		}
		if d.Pre == "" {
			d.Pre = randomToken()
			http.SetCookie(w, &http.Cookie{Name: preCookie, Value: d.Pre, Path: "/login", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 900})
		}
		d.Owner, d.OwnerAdmin = s.ownerOf(r)
		if code != 0 {
			w.WriteHeader(code)
		}
		s.render(q, "login", "Вхід", d)
	}
	if r.Method != http.MethodPost {
		show(loginData{Next: next}, 0)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	r.ParseForm()
	c, err := r.Cookie(preCookie)
	if err != nil || c.Value == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.FormValue("pre"))) != 1 {
		show(loginData{Next: next, Err: "форма застаріла — спробуйте ще раз"}, http.StatusUnauthorized)
		return
	}
	now := time.Now()
	name := strings.TrimSpace(r.FormValue("name"))
	if wait := s.lim.wait(now); wait > 0 {
		show(loginData{Next: next, Name: name, Err: fmt.Sprintf("забагато невдалих спроб — зачекайте %s", wait.Round(time.Second))}, http.StatusTooManyRequests)
		return
	}
	// сеанс Windows, з якого відкрито браузер, — лише адміністратор (пароль тоді навіть не перевіряється)
	owner, ownerAdmin := s.ownerOf(r)
	if owner == "" || !ownerAdmin {
		s.audit(r, name, "login-refused", "the browser runs as "+orNone(owner)+": not an administrator")
		show(loginData{Next: next, Name: name, Err: "веб DocScan відкривається лише із сеансу Windows адміністратора"}, http.StatusForbidden)
		return
	}
	account, err := s.acc.Logon(name, r.FormValue("password"))
	if err == nil && !strings.EqualFold(account, owner) {
		// пароль іншого облікового запису: увійти можна лише тим, під яким працює Windows (браузер)
		err = fmt.Errorf("увійдіть обліковим записом, під яким працює Windows: %s", owner)
	}
	if err != nil {
		s.failed(r, name, "login-failed", err, now)
		show(loginData{Next: next, Name: name, Err: err.Error()}, http.StatusUnauthorized)
		return
	}
	s.lim.ok()
	tok := s.ss.add(account, name, now)
	http.SetCookie(w, &http.Cookie{Name: preCookie, Value: "", Path: "/login", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	s.audit(r, account, "login", "")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// failed — невдалий вхід або підтвердження: лічильник спроб і запис аудиту (і про блокування, якщо настало).
func (s *server) failed(r *http.Request, name, action string, err error, now time.Time) {
	locked := s.lim.fail(now)
	detail := ""
	if errors.Is(err, errNotAllowed) {
		detail = "the account is not an administrator"
	} else if err != nil && !errors.Is(err, errBadLogon) {
		detail = "not the account of the Windows session"
	}
	s.audit(r, name, action, detail)
	if locked > 0 {
		s.audit(r, name, "login-locked", fmt.Sprintf("%d failed sign-ins in a row - sign-in locked for %s", s.lim.failures(), locked))
	}
}

func (s *server) logout(q *req) {
	if q.r.Method == http.MethodPost {
		s.ss.end(q.tok)
		s.audit(q.r, q.user(), "logout", "")
	}
	http.SetCookie(q.w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(q.w, q.r, "/login", http.StatusSeeOther)
}

// ---------------------------------------------------------------- підтвердження небезпечних дій

// confirmRoutes — дії, що послаблюють захист або знищують дані, і сторінка, куди повернутись, якщо пароль не
// підтверджено. Скан із видаленням (/scan/start, action=delete) — окремо, у needsConfirm.
var confirmRoutes = map[string]string{
	"/mode":               "/mode",
	"/scan/usb":           "/scan",
	"/exceptions/add":     "/exceptions",
	"/exceptions/remove":  "/exceptions",
	"/quarantine/restore": "/quarantine",
	"/quarantine/delete":  "/quarantine",
	"/updates":            "/updates",
}

// needsConfirm — POST r потребує пароль Windows ще раз; back — куди повернутись, якщо ні.
func needsConfirm(r *http.Request) (back string, need bool) {
	if r.URL.Path == "/scan/start" {
		// перша форма скану з видаленням веде на сторінку підтвердження (там і пароль), видаляє — друга, confirm=on
		return "/scan", r.FormValue("action") == "delete" && r.FormValue("confirm") == "on"
	}
	back, need = confirmRoutes[r.URL.Path]
	return back, need
}

// confirm — пароль Windows із форми того, хто увійшов. false — відповідь уже надіслано (повернення з помилкою).
func (s *server) confirm(q *req, back string) bool {
	now := time.Now()
	fail := func(msg string) bool {
		http.Redirect(q.w, q.r, back+"?err="+url.QueryEscape("не виконано: "+msg), http.StatusSeeOther)
		return false
	}
	if wait := s.lim.wait(now); wait > 0 {
		return fail(fmt.Sprintf("забагато невдалих спроб — зачекайте %s", wait.Round(time.Second)))
	}
	account, err := s.acc.Logon(q.ss.name, q.r.FormValue(confirmField))
	if err == nil && !strings.EqualFold(account, q.ss.account) {
		err = errBadLogon
	}
	if err != nil {
		s.failed(q.r, q.ss.account, "confirm-failed", err, now)
		return fail("пароль Windows не підтверджено")
	}
	s.lim.ok()
	return true
}

// orNone — "(unknown)" замість порожнього рядка (у текстах аудиту).
func orNone(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}
