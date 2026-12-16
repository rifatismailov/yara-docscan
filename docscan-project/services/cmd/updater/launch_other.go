//go:build !windows

package main

import "fmt"

// programUpdates — оновлення самої програми (пакет релізу, install.ps1) — лише на Windows; DocScan — продукт лише
// для Windows, цей файл — щоб код збирався і тести йшли на Mac / Linux.
const programUpdates = false

// поза Windows інсталятора немає (тут — щоб збирались тести)
func launchInstaller(pkgDir, resultFile, logFile string, extra ...string) error {
	return fmt.Errorf("install.ps1 runs on Windows only")
}
