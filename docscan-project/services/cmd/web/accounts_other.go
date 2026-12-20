//go:build !windows

package main

import "errors"

// Не Windows: облікових записів Windows немає (тут — щоб код збирався і тести йшли; тести підставляють свої).
type noAccounts struct{}

func newAccounts() accounts { return noAccounts{} }

func (noAccounts) Logon(name, password string) (string, error) {
	return "", errors.New("вхід обліковим записом Windows — лише на Windows")
}
