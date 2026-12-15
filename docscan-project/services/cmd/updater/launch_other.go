//go:build !windows

package main

import "fmt"

// programUpdates — оновлення самої програми: пакет релізу (install.ps1) — лише для Windows. На macOS / Linux updater
// оновлює правила і винятки; програму — новим пакетом вручну (deploy/macos/install-macos.sh).
const programUpdates = false

// поза Windows інсталятора немає (тут — щоб збирались тести)
func launchInstaller(pkgDir, resultFile, logFile string, extra ...string) error {
	return fmt.Errorf("install.ps1 runs on Windows only")
}
