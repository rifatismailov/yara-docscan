// Package osname: file names of the DocScan programs on this OS. Windows: yara64.exe, yarac64.exe,
// docscan-*.exe (the names of the Windows build); macOS / Linux: yara, yarac, docscan-* (no extension).
package osname

import "runtime"

// Exe: name + ".exe" on Windows, name as it is elsewhere (docscan-updater -> docscan-updater.exe)
func Exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// Yara: the scanner (yara64.exe on Windows, yara elsewhere)
func Yara() string {
	if runtime.GOOS == "windows" {
		return "yara64.exe"
	}
	return "yara"
}

// Yarac: the rules compiler (yarac64.exe on Windows, yarac elsewhere)
func Yarac() string {
	if runtime.GOOS == "windows" {
		return "yarac64.exe"
	}
	return "yarac"
}
