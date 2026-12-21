package main

// Винятки організації — команди адміністратора і інсталятора (не служба):
//
//	docscan-updater -CheckList [white] <файл>          перевірити файл тим самим кодом, що й watcher (install.ps1)
//	docscan-updater -NewListKey -Out <org-lists.key>   ключ організації для підпису списків (listsign.go)
//	docscan-updater -SignList <файл> -Key <org-lists.key>   новий serial + <файл>.sig
//
// "white" / -Kind white — від часів двох списків, приймаються; "black" — помилка (чорний список прибрано).

import (
	"fmt"
	"os"

	"docscan/services/pkg/orglists"
)

// listsCLI — якщо args — команда списків, виконати її: (код виходу, true).
func listsCLI(args []string) (int, bool) {
	if len(args) < 2 {
		return 0, false
	}
	switch args[1] {
	case "-CheckList":
		switch len(args) {
		case 3:
			return checkListCmd("white", args[2]), true
		case 4:
			return checkListCmd(args[2], args[3]), true
		}
		return checkListCmd("", ""), true
	case "-NewListKey":
		return newListKeyCmd(args[1:]), true
	case "-SignList":
		return signListCmd(args[1:]), true
	case "-EncryptOld":
		return encryptOldCmd(args[1:]), true
	}
	return 0, false
}

// checkListCmd — 0 і кількість записів, або 1 і причина.
func checkListCmd(kind, p string) int {
	if kind == "black" {
		fmt.Println("ERROR: the black list was removed - only exceptions (whitelist.json)")
		return 2
	}
	if kind != "white" || p == "" {
		fmt.Println("usage: docscan-updater -CheckList <whitelist.json>")
		return 2
	}
	b, err := os.ReadFile(p)
	if err == nil {
		var l *orglists.List
		if l, err = orglists.ParseNew(b); err == nil { // exceptions by sha256 only
			fmt.Printf("OK: %d entries (serial %d)\n", len(l.Entries), l.Serial)
			return 0
		}
	}
	fmt.Printf("ERROR: %s: %v\n", p, err)
	return 1
}
