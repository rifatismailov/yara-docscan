package main

// Вхід обліковим записом Windows лише адміністратора і лише з його сеансу (перевірку пароля підміняє fakeAccounts,
// власника браузера — fakeOwner; справжні LogonUser і таблицю TCP перевіряє install_smoke.ps1 у пісочниці, docscan-test-vectors) і
// пароль ще раз для небезпечних дій.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	testAccount  = `TESTPC\tester`
	testPassword = "a long test password"
)

// fakeAccounts — облікові записи для тестів: ім'я -> пароль; "viewer" — правильний пароль, але не в групі.
type fakeAccounts struct{}

func (fakeAccounts) Logon(name, password string) (string, error) {
	switch {
	case (name == "tester" || name == testAccount) && password == testPassword:
		return testAccount, nil
	case name == "viewer" && password == "viewer password":
		return `TESTPC\viewer`, errNotAllowed
	}
	return "", errBadLogon
}

// fakeOwner — під ким «працює браузер» у тестах (за замовчуванням — testAccount, адміністратор).
type fakeOwner struct {
	account string
	admin   bool
}

func (o *fakeOwner) get(string, int) (string, bool) { return o.account, o.admin }

// webClient — запити до сервера з cookie, як браузер.
type webClient struct {
	s       *server
	cookies map[string]*http.Cookie
}

func (c *webClient) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, "https://127.0.0.1:8741"+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, "https://127.0.0.1:8741"+path, nil)
	}
	for _, k := range c.cookies {
		r.AddCookie(k)
	}
	w := httptest.NewRecorder()
	c.s.ServeHTTP(w, r)
	for _, k := range w.Result().Cookies() {
		if k.MaxAge < 0 {
			delete(c.cookies, k.Name)
		} else {
			c.cookies[k.Name] = k
		}
	}
	return w
}

// login — форма входу: токен форми, потім ім'я і пароль.
func (c *webClient) login(name, password string) *httptest.ResponseRecorder {
	c.do("GET", "/login", nil)
	pre := c.cookies[preCookie]
	if pre == nil {
		return httptest.NewRecorder()
	}
	return c.do("POST", "/login", url.Values{"pre": {pre.Value}, "next": {"/"}, "name": {name}, "password": {password}})
}

func newTestServer(t *testing.T) (*server, paths, *webClient, *fakeOwner) {
	p := testPaths(t)
	s, err := newServer(p, "127.0.0.1:8741", newLogger(p.webLog()))
	if err != nil {
		t.Fatal(err)
	}
	o := &fakeOwner{testAccount, true}
	s.acc, s.owner = fakeAccounts{}, o.get
	return s, p, &webClient{s: s, cookies: map[string]*http.Cookie{}}, o
}

// the whole sign-in flow: Host check, redirect to the login, wrong password, an account outside the groups,
// a Windows account in the group -> session cookie, the account on the pages and in the audit, logout
func TestSignInFlow(t *testing.T) {
	s, p, c, _ := newTestServer(t)
	// another Host (DNS rebinding) -> refused
	r := httptest.NewRequest("GET", "https://evil.example:8741/", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("foreign Host: %d", w.Code)
	}
	if w := c.do("GET", "/", nil); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Fatalf("no session: %d %s", w.Code, w.Header().Get("Location"))
	}
	if lg := c.do("GET", "/login", nil).Body.String(); !strings.Contains(lg, "користувач Windows") || strings.Contains(lg, "initial-password") {
		t.Fatal("login page: no Windows account form")
	}
	if w := c.login("tester", "wrong"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "неправильний") {
		t.Fatalf("wrong password: %d", w.Code)
	}
	if w := c.login("viewer", "viewer password"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "не адміністратор") {
		t.Fatalf("not an administrator: %d", w.Code)
	}
	if b, _ := os.ReadFile(p.resultsLog()); !strings.Contains(string(b), `"action":"login-failed","detail":"the account is not an administrator","user":"viewer"`) {
		t.Fatalf("no login-failed record for the account that is not an administrator:\n%s", b)
	}
	s.lim.ok()
	w = c.login("tester", testPassword)
	sc := c.cookies[sessionCookie]
	if w.Code != http.StatusSeeOther || sc == nil || w.Header().Get("Location") != "/" || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode {
		t.Fatalf("login: %d %s %+v", w.Code, w.Header().Get("Location"), sc)
	}
	if w := c.do("GET", "/", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `TESTPC\tester`) {
		t.Fatalf("status page: %d", w.Code)
	}
	if w := c.do("POST", "/mode", url.Values{"csrf": {"bad"}, "mode": {"detect"}}); w.Code != http.StatusForbidden {
		t.Fatalf("bad CSRF: %d", w.Code)
	}
	if l := auditHas(t, p, "login"); !strings.Contains(l, testAccount[len(`TESTPC\`):]) {
		t.Fatalf("login record: %s", l)
	}
	csrf := s.ss.get(sc.Value, time.Now()).csrf
	c.do("POST", "/logout", url.Values{"csrf": {csrf}})
	if w := c.do("GET", "/", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("after logout: %d", w.Code)
	}
	auditHas(t, p, "logout")
	if w := c.do("GET", "/password", nil); w.Code == 200 {
		t.Fatal("the password page must be gone")
	}
}

// a dangerous action needs the Windows password again: without it / with a wrong one - nothing changes, audited
func TestConfirmDangerous(t *testing.T) {
	s, p, do := signedIn(t)
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/mode", url.Values{"mode": {"detect"}}},
		{"/scan/usb", url.Values{"usb": {"off"}}},
		{"/exceptions/add", url.Values{"path": {`C:\x\*.exe`}, "comment": {"test"}}},
		{"/quarantine/delete", url.Values{"name": {"x"}, "confirm": {"on"}}},
		{"/updates", url.Values{"mode": {"off"}}},
		{"/scan/start", url.Values{"kind": {"path"}, "path": {p.data}, "action": {"delete"}, "confirm": {"on"}}},
	} {
		for _, pw := range []string{"", "wrong"} {
			tc.form.Set(confirmField, pw)
			w := do("POST", tc.path, tc.form)
			if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "err=") {
				t.Errorf("%s with password %q: %d %s", tc.path, pw, w.Code, w.Header().Get("Location"))
			}
			s.lim.ok()
		}
	}
	if set, _ := readSettings(p); set.DetectOnly != nil || set.USBScan != "" {
		t.Fatalf("settings changed without the password: %+v", set)
	}
	if b, _ := os.ReadFile(p.listFile(true)); strings.Contains(string(b), `C:\\x`) {
		t.Fatal("an exception added without the password")
	}
	auditHas(t, p, "confirm-failed")
	// the right password: done; the error message comes back on the page
	if w := do("POST", "/mode", url.Values{"mode": {"detect"}}); w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "err=") {
		t.Fatalf("mode with the password: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := do("GET", "/mode?err="+url.QueryEscape("не виконано: пароль Windows не підтверджено"), nil); !strings.Contains(w.Body.String(), "не підтверджено") {
		t.Fatal("no error on the page")
	}
	if w := do("GET", "/mode?err="+url.QueryEscape("будь-який текст з посилання"), nil); strings.Contains(w.Body.String(), "будь-який текст") {
		t.Fatal("an arbitrary err text is shown")
	}
	// not dangerous: no password needed (scan without deleting, stop)
	if w := do("POST", "/scan/start", url.Values{"kind": {"path"}, "path": {p.data}, "action": {"detect"}, confirmField: {""}}); strings.Contains(w.Header().Get("Location"), "err=") {
		t.Fatalf("a detect-only scan must not ask for the password: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// 3 wrong passwords in a row -> sign-in locked, audited; the old password files of earlier versions are removed
func TestLockoutAndOldAuth(t *testing.T) {
	s, p, c, _ := newTestServer(t)
	for i := 0; i < 3; i++ {
		c.login("tester", "wrong")
	}
	if l := auditHas(t, p, "login-locked"); !strings.Contains(l, "3 failed sign-ins") {
		t.Fatalf("lockout record: %s", l)
	}
	if w := c.login("tester", testPassword); w.Code != http.StatusTooManyRequests {
		t.Fatalf("locked, but signed in: %d", w.Code)
	}
	s.lim.ok()
	os.WriteFile(p.authFile(), []byte(`{"user":"admin","hash":"x"}`), 0o600)
	os.WriteFile(p.initialPw(), []byte("password: x"), 0o600)
	removeOldAuth(p, s.log)
	if fileExists(p.authFile()) || fileExists(p.initialPw()) {
		t.Fatal("old auth.json / initial-password.txt kept")
	}
}

// only from the Windows session of an administrator, and only with the account of that session
func TestAdminSessionOnly(t *testing.T) {
	s, p, c, o := newTestServer(t)
	// the browser runs as a user who is not an administrator: refused even with an administrator's password
	*o = fakeOwner{`TESTPC\viewer`, false}
	if lg := c.do("GET", "/login", nil).Body.String(); !strings.Contains(lg, `TESTPC\viewer`) {
		t.Fatal("the login page must say the session is not an administrator's")
	}
	if w := c.login("tester", testPassword); w.Code != http.StatusForbidden || c.cookies[sessionCookie] != nil {
		t.Fatalf("a non-administrator session: %d", w.Code)
	}
	if l := auditHas(t, p, "login-refused"); !strings.Contains(l, "viewer") {
		t.Fatalf("login-refused record: %s", l)
	}
	// unknown owner (the connection not found): refused
	*o = fakeOwner{"", false}
	if w := c.login("tester", testPassword); w.Code != http.StatusForbidden {
		t.Fatalf("unknown session: %d", w.Code)
	}
	// an administrator's session, but the password of ANOTHER administrator: refused
	*o = fakeOwner{`TESTPC\other`, true}
	if w := c.login("tester", testPassword); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `TESTPC\other`) {
		t.Fatalf("another account than the session: %d", w.Code)
	}
	s.lim.ok()
	// the session's own account: in; then the cookie used from another Windows session: refused
	*o = fakeOwner{testAccount, true}
	if w := c.login("tester", testPassword); w.Code != http.StatusSeeOther {
		t.Fatalf("own account: %d", w.Code)
	}
	if w := c.do("GET", "/", nil); w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	*o = fakeOwner{`TESTPC\other`, true}
	if w := c.do("GET", "/", nil); w.Code != http.StatusForbidden {
		t.Fatalf("the session from another Windows session: %d", w.Code)
	}
	auditHas(t, p, "session-refused")
}
