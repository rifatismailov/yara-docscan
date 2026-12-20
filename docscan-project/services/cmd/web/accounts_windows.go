//go:build windows

package main

// Перевірка облікового запису Windows: LogonUserW (пароль перевіряє Windows, як під час входу в систему — з її
// політикою блокування і записом 4624 / 4625 у журнал безпеки), далі — групи з токена входу.

import (
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	logon32LogonInteractive = 2
	logon32LogonNetwork     = 3
	logon32ProviderDefault  = 0
	errLogonTypeNotGranted  = windows.Errno(1385) // політика забороняє цей вид входу (напр. «з мережі» для локальних)
	errAccountLockedOut     = windows.Errno(1909)
	errAccountDisabled      = windows.Errno(1331)
	errPasswordExpired      = windows.Errno(1330)
	errPasswordMustChange   = windows.Errno(1907)
)

var procLogonUserW = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

type systemAccounts struct{}

func newAccounts() accounts { return systemAccounts{} }

// splitLogonName — "ПК\user" -> ("user", "ПК"); "user@пошта" (обліковий запис Microsoft, UPN) -> ("user@пошта", "");
// "user" або ".\user" -> ("user", ".") — локальний запис цього ПК.
func splitLogonName(name string) (user, domain string) {
	if i := strings.IndexByte(name, '\\'); i >= 0 {
		return name[i+1:], name[:i]
	}
	if strings.Contains(name, "@") {
		return name, ""
	}
	return name, "."
}

func logonUser(user, domain, password string, kind uint32) (windows.Token, error) {
	u, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return 0, errBadLogon
	}
	pw, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return 0, errBadLogon
	}
	var d *uint16
	if domain != "" {
		if d, err = windows.UTF16PtrFromString(domain); err != nil {
			return 0, errBadLogon
		}
	}
	var tok windows.Token
	r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(pw)),
		uintptr(kind), logon32ProviderDefault, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return 0, e
	}
	return tok, nil
}

func (systemAccounts) Logon(name, password string) (string, error) {
	if name == "" || password == "" {
		return "", errBadLogon
	}
	user, domain := splitLogonName(name)
	// вхід «з мережі» — найлегший (без сеансу); якщо політика його забороняє локальним записам (базові налаштування
	// безпеки Microsoft) — інтерактивний, як під час входу на цьому ПК
	tok, err := logonUser(user, domain, password, logon32LogonNetwork)
	if errors.Is(err, errLogonTypeNotGranted) {
		tok, err = logonUser(user, domain, password, logon32LogonInteractive)
	}
	switch {
	case err == nil:
	case errors.Is(err, errAccountLockedOut):
		return "", errors.New("обліковий запис заблоковано Windows після невдалих спроб — зачекайте або зверніться до адміністратора")
	case errors.Is(err, errAccountDisabled):
		return "", errors.New("обліковий запис Windows вимкнено")
	case errors.Is(err, errPasswordExpired), errors.Is(err, errPasswordMustChange):
		return "", errors.New("пароль Windows прострочено — змініть його під час входу в Windows")
	default:
		return "", errBadLogon
	}
	defer tok.Close()
	account, err := tokenAccount(tok)
	if err != nil {
		return "", errBadLogon
	}
	ok, err := tokenAllowed(tok)
	if err != nil {
		return "", err
	}
	if !ok {
		return account, errNotAllowed
	}
	return account, nil
}

// tokenAccount — ПК\user власника токена.
func tokenAccount(tok windows.Token) (string, error) {
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	acc, dom, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return "", err
	}
	return dom + `\` + acc, nil
}

// tokenAllowed — у токені є група «Адміністратори». Членство рахується і тоді, коли група лише «для заборони»
// (USE_FOR_DENY_ONLY): так UAC позначає адміністраторів у токені без підвищення прав.
func tokenAllowed(tok windows.Token) (bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	tg, err := tok.GetTokenGroups()
	if err != nil {
		return false, err
	}
	for _, g := range tg.AllGroups() {
		if g.Sid.Equals(admins) {
			return true, nil
		}
	}
	return false, nil
}
