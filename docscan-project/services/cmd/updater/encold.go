package main

// -EncryptOld — перехід на зашифроване сховище (services/pkg/dsenc), запускає install.ps1 / install-macos.sh
// ПЕРЕД тим, як прибрати старі винятки антивіруса: усе, що попередні версії тримали відкритим текстом, —
// зашифрувати на місці, щоб антивірус не знайшов сигнатур / шкідливого вмісту в теках DocScan:
//
//	docscan-updater -EncryptOld -InstallDir <InstallDir> -DataDir <DataDir>
//
//	<InstallDir>\rules, rules.prev                 файли правил (dsenc.IsRuleFile)
//	<DataDir>\update\rules-packages\<версія>       розпаковані пакети правил (те саме)
//	<DataDir>\quarantine (з підтеками)             *.docscan-bak
//	<DataDir>\macros                               *.vba.txt, *.objects.txt
//	<DataDir>\results\rules.yarc                   скомпільовані правила старого watcher-а — видаляються
//	                                               (новий компілює їх зашифрованими під час старту)
//
// Вихід: 0 і підсумок; 1 — щось не вдалося (причина в рядку ERROR).

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"docscan/services/pkg/dsenc"
)

func encryptOldCmd(args []string) int {
	fs := flag.NewFlagSet("EncryptOld", flag.ContinueOnError)
	fs.Bool("EncryptOld", true, "")
	inst := fs.String("InstallDir", "", "DocScan program folder")
	data := fs.String("DataDir", "", "DocScan data folder")
	if err := fs.Parse(args); err != nil || *inst == "" || *data == "" {
		fmt.Println("usage: docscan-updater -EncryptOld -InstallDir <dir> -DataDir <dir>")
		return 2
	}
	rc := 0
	rules := 0
	dirs := []string{filepath.Join(*inst, "rules"), filepath.Join(*inst, "rules.prev")}
	if ents, err := os.ReadDir(filepath.Join(*data, "update", "rules-packages")); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join(*data, "update", "rules-packages", e.Name()))
			}
		}
	}
	for _, d := range dirs {
		if _, err := os.Stat(d); err != nil {
			continue
		}
		n, err := dsenc.EncryptRules(d)
		rules += n
		if err != nil {
			fmt.Printf("ERROR: %s: %v\n", d, err)
			rc = 1
		}
		if left, _ := dsenc.ClearRules(d); len(left) > 0 {
			fmt.Printf("ERROR: %s: %d rule file(s) still in clear, e.g. %s\n", d, len(left), left[0])
			rc = 1
		}
	}
	q, err := dsenc.EncryptSuffix(filepath.Join(*data, "quarantine"), ".docscan-bak")
	if err != nil && !os.IsNotExist(err) {
		fmt.Printf("ERROR: quarantine: %v\n", err)
		rc = 1
	}
	m, err := dsenc.EncryptSuffix(filepath.Join(*data, "macros"), ".vba.txt", ".objects.txt")
	if err != nil && !os.IsNotExist(err) {
		fmt.Printf("ERROR: macros: %v\n", err)
		rc = 1
	}
	if yc := filepath.Join(*data, "results", "rules.yarc"); fileInClear(yc) {
		os.Remove(yc)
	}
	fmt.Printf("encrypted: %d rule file(s), %d quarantine file(s), %d macro store file(s)\n", rules, q, m)
	return rc
}

func fileInClear(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	h := make([]byte, len(dsenc.Magic))
	n, _ := f.Read(h)
	return !dsenc.Is(h[:n])
}
