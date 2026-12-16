//go:build !windows

package main

// Не Windows: лише щоб код збирався і тести йшли на Mac / Linux. Агент DocScan — тільки для Windows
// (fs_windows.go): стеження за теками тут немає, решта — найпростіші заміни.

import (
	"os"
	"os/exec"
	"sync/atomic"
)

func hideWindow(cmd *exec.Cmd) {}
func fileLocked(p string) bool { return false }
func archiveBit(p string) bool { return false }

func ansiToUTF8(b []byte) string { // Latin-1
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func hostName() string { h, _ := os.Hostname(); return h }

type cpuMeter struct{}

func (m *cpuMeter) busy() float64 { return -1 } // невідомо: пул тоді масштабується лише за чергою

// watchTree — подій немає (живе стеження лише на Windows). Помилки не повертає, щоб ватчер стартував у тестах:
// скани за командою, USB, аудит конфігурації працюють і без подій.
func watchTree(root string, out chan<- fsEvent, overflow *atomic.Bool, log *Logger) error {
	log.Log("WARN", "live watching is Windows only: %s is not watched", root)
	return nil
}
